// Browser-to-browser transfer over a WebRTC data channel. The photos are already encrypted for the
// recipient before they get here, so the connection itself does not have to be trusted.
//
// For each photo the sender sends a JSON header, then the data in chunks, and waits for
// {"id", "ok"}, which the recipient sends once the photo is safely stored.
const CHUNK = 16 * 1024;
const HIGH_WATER = 1024 * 1024;
const MAX_PHOTO = 30 * 1024 * 1024;
const GATHER_MS = 2000;
const CONNECT_MS = 15_000;
const IDLE_MS = 45_000;

export const directSupported = () => 'RTCPeerConnection' in globalThis;

// Waits until all our network addresses are in the description, so one message each way is enough.
function gathered(pc) {
  if (pc.iceGatheringState === 'complete') return Promise.resolve();
  return new Promise((resolve) => {
    setTimeout(resolve, GATHER_MS);
    pc.addEventListener('icegatheringstatechange', () => pc.iceGatheringState === 'complete' && resolve());
  });
}

// Connects to the other person. `exchange` delivers our offer and resolves to their answer.
export async function connect({ iceServers, exchange }) {
  const pc = new RTCPeerConnection({ iceServers });
  const channel = pc.createDataChannel('photos');
  channel.bufferedAmountLowThreshold = HIGH_WATER / 4;
  const broken = new Promise((_, reject) => {
    const fail = () => reject(new Error('The direct connection was lost'));
    channel.addEventListener('close', fail);
    channel.addEventListener('error', fail);
    pc.addEventListener('connectionstatechange', () => ['failed', 'closed'].includes(pc.connectionState) && fail());
  });
  broken.catch(() => {}); // only matters while something is waiting on it
  const until = (event, ms, test = () => true) => {
    let timer;
    let listener;
    const wait = new Promise((resolve, reject) => {
      timer = setTimeout(() => reject(new Error('The direct connection timed out')), ms);
      listener = (e) => test(e) && resolve(e);
      channel.addEventListener(event, listener);
    });
    return Promise.race([wait, broken]).finally(() => { clearTimeout(timer); channel.removeEventListener(event, listener); });
  };
  try {
    await pc.setLocalDescription();
    await gathered(pc);
    const sdp = await exchange(pc.localDescription.sdp);
    const opened = until('open', CONNECT_MS);
    opened.catch(() => {});
    await pc.setRemoteDescription({ type: 'answer', sdp });
    await opened;
  } catch (e) {
    pc.close();
    throw e;
  }
  return {
    // Resolves to true once the other side has stored the photo, or false if it refused it.
    async send(header, thumb, full) {
      const data = new Blob([thumb, full]);
      channel.send(JSON.stringify({ ...header, thumbSize: thumb.byteLength, size: data.size }));
      const isReply = (e) => { try { return JSON.parse(e.data).id === header.photoId; } catch { return false; } };
      let reply = null;
      const onReply = (e) => { if (isReply(e)) reply = e; };
      channel.addEventListener('message', onReply);
      try {
        const bytes = new Uint8Array(await data.arrayBuffer());
        for (let i = 0; i < bytes.length && !reply; i += CHUNK) {
          if (channel.bufferedAmount > HIGH_WATER) await until('bufferedamountlow', IDLE_MS);
          if (channel.readyState !== 'open') throw new Error('The direct connection was lost');
          channel.send(bytes.subarray(i, i + CHUNK));
        }
        reply ??= await until('message', IDLE_MS, isReply);
        return JSON.parse(reply.data).ok === true;
      } finally { channel.removeEventListener('message', onReply); }
    },
    close: () => pc.close(),
  };
}

// Answers someone's offer. `onphoto(header, data)` stores one photo and may throw to refuse it.
export async function accept({ iceServers, sdp, onphoto, onclose }) {
  const pc = new RTCPeerConnection({ iceServers });
  let idle;
  let closed = false;
  const close = () => {
    if (closed) return;
    closed = true;
    clearTimeout(idle);
    pc.close();
    onclose();
  };
  const alive = () => { clearTimeout(idle); idle = setTimeout(close, IDLE_MS); };
  alive();
  pc.addEventListener('connectionstatechange', () => ['failed', 'closed'].includes(pc.connectionState) && close());
  pc.addEventListener('datachannel', ({ channel }) => {
    channel.binaryType = 'arraybuffer';
    channel.addEventListener('close', close);
    let header = null;
    let chunks = [];
    let received = 0;
    channel.addEventListener('message', ({ data }) => {
      alive();
      if (typeof data === 'string') {
        try { header = JSON.parse(data); } catch { return close(); }
        chunks = [];
        received = 0;
        if (!Number.isInteger(header?.size) || header.size < 1 || header.size > MAX_PHOTO) close();
        return;
      }
      if (!header) return close();
      chunks.push(data);
      received += data.byteLength;
      if (received > header.size) return close();
      if (received < header.size) return;
      const current = header;
      const parts = chunks;
      header = null;
      chunks = [];
      new Blob(parts).arrayBuffer().then((bytes) => onphoto(current, bytes)).then(() => true, (e) => {
        console.error('Refused a photo', e);
        return false;
      }).then((ok) => { if (channel.readyState === 'open') channel.send(JSON.stringify({ id: current.photoId, ok })); });
    });
  });
  try {
    await pc.setRemoteDescription({ type: 'offer', sdp });
    await pc.setLocalDescription();
    await gathered(pc);
  } catch (e) {
    close();
    throw e;
  }
  return { sdp: pc.localDescription.sdp, close };
}
