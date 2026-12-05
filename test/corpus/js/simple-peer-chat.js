import Peer from 'simple-peer';

export function startCall(stream, signal) {
  const peer = new Peer({ initiator: location.hash === '#host', trickle: false, stream });

  peer.on('signal', (data) => signal.send(JSON.stringify(data)));
  signal.onmessage = (e) => peer.signal(JSON.parse(e.data));

  peer.on('stream', (remote) => {
    document.querySelector('video#remote').srcObject = remote;
  });
  return peer;
}
