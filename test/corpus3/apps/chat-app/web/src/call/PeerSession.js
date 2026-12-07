// One 1:1 call. Signalling goes over the chat websocket; media goes peer to peer
// when NAT allows it, otherwise through our TURN relays.

const BASE_CONFIG = {
  bundlePolicy: 'max-bundle',
  rtcpMuxPolicy: 'require',
  iceCandidatePoolSize: 2,
};

export class PeerSession extends EventTarget {
  /**
   * @param {object} opts
   * @param {import('./signalling').SignallingChannel} opts.signalling
   * @param {RTCIceServer[]} opts.iceServers  short-lived TURN credentials from /api/calls/turn
   * @param {string} opts.callId
   */
  constructor({ signalling, iceServers, callId }) {
    super();
    this.signalling = signalling;
    this.iceServers = iceServers;
    this.callId = callId;
    this.pc = null;
    this.polite = false;
    this.makingOffer = false;
    this.ignoreOffer = false;
  }

  async start(localStream, { polite }) {
    this.polite = polite;
    this.pc = new RTCPeerConnection({ ...BASE_CONFIG, iceServers: this.iceServers });

    for (const track of localStream.getTracks()) {
      this.pc.addTrack(track, localStream);
    }

    this.pc.ontrack = ({ streams }) => {
      this.dispatchEvent(new CustomEvent('remote-stream', { detail: streams[0] }));
    };
    this.pc.onicecandidate = ({ candidate }) => {
      this.signalling.send(this.callId, { type: 'candidate', candidate });
    };
    this.pc.onconnectionstatechange = () => {
      const state = this.pc.connectionState;
      this.dispatchEvent(new CustomEvent('state', { detail: state }));
      if (state === 'failed') this.pc.restartIce();
    };
    this.pc.onnegotiationneeded = async () => {
      try {
        this.makingOffer = true;
        await this.pc.setLocalDescription();
        this.signalling.send(this.callId, { type: 'description', description: this.pc.localDescription });
      } catch (err) {
        console.error('[call] negotiation failed', err);
      } finally {
        this.makingOffer = false;
      }
    };

    this.signalling.on(this.callId, (msg) => this.#onSignal(msg));
  }

  // "Perfect negotiation": the polite side yields on an offer collision.
  async #onSignal({ type, description, candidate }) {
    try {
      if (type === 'description') {
        const collision =
          description.type === 'offer' && (this.makingOffer || this.pc.signalingState !== 'stable');
        this.ignoreOffer = !this.polite && collision;
        if (this.ignoreOffer) return;

        await this.pc.setRemoteDescription(description);
        if (description.type === 'offer') {
          await this.pc.setLocalDescription();
          this.signalling.send(this.callId, { type: 'description', description: this.pc.localDescription });
        }
      } else if (type === 'candidate') {
        try {
          await this.pc.addIceCandidate(candidate);
        } catch (err) {
          if (!this.ignoreOffer) throw err;
        }
      }
    } catch (err) {
      console.error('[call] signal handling failed', err);
    }
  }

  hangUp() {
    if (!this.pc) return;
    for (const sender of this.pc.getSenders()) sender.track?.stop();
    this.pc.close();
    this.pc = null;
    this.signalling.off(this.callId);
    this.dispatchEvent(new CustomEvent('state', { detail: 'closed' }));
  }
}
