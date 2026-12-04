# Calls and media

[Back to the manual](README.md)

## A call from start to end

1. The caller's INVITE arrives. `telesto` checks it and answers
   100 Trying.
2. It places the call to `--route`, keeping the user the caller dialled,
   or does what the [script](scripting.md) says. Its INVITE carries the
   caller's codecs, followed by any codec it could transcode them to.
   A target whose host is a name is first looked up in DNS, where
   [names](options.md#names) are on, and its addresses tried in turn.
3. Ringing (180) is passed back to the caller as signalling. Early
   media (183 with SDP) is passed back and its audio is carried.
4. The callee's 200 OK is answered to the caller, and both sides are
   acknowledged.
5. Media flows through the server until either side hangs up. A BYE
   from one side is passed to the other, and a call record is written.

`telesto` is a back-to-back server: each side has its own dialog,
Call-ID and tags, and it never passes one side's headers to the other
as they are.

## When a call is refused

| Answer | Why |
|---|---|
| 400 | A malformed request, a call to a `sips:` URI whose Contact is not `sips:` (RFC 5630 5.1.2), or a dialled user the outgoing INVITE cannot carry as it is |
| 406 | The caller does not accept SDP |
| 415 | A body that is not SDP |
| 416 | A scheme other than `sip:`, `sips:` or `tel:`, or a `sips:` URI that did not come over TLS. Such a request would rather fail than go on without TLS, and the caller may not try it again as `sip:` |
| 422 | A session interval below the server's minimum |
| 480 | The callee did not answer within `--timer-c` |
| 482 | The request reached the server twice by different paths (a loop) |
| 483 | Max-Forwards reached 0 |
| 488 | The two sides share no codec, and the server cannot transcode between them |
| 501 | A method the server does not handle (it answers with Allow) |
| 503 | The core is busy or draining, with Retry-After |

## Media

- **Each call leg has its own media port** on the media core its call
  was given. The port identifies the stream, so a peer behind NAT is
  found by its first packet (latching). Packets from any other source
  are dropped.
- **Relay:** when both sides share a codec, packets are passed on with
  their headers rewritten, and re-encrypted where SRTP is used. Nothing
  is decoded.
- **Transcoding:** when the two sides share no codec, the server
  transcodes between G.711 A-law, G.711 µ-law, G.722 and Opus. Other
  pairs get 488. See [Codecs](#codecs).
- **SRTP:** offered when the caller offers it, with keys in the SDP
  (SDES). Each side gets its own key.
- **RTCP** is supported on the RTP port only (`rtcp-mux`). The server
  ends each side's RTCP and sends its own.
- **Key presses** (telephone events) pass between the sides. When only
  one side has them, they end at the server.
- **Media timeout:** an answered call whose leg sends nothing for 60
  seconds is ended, with the cause `media_timeout` in its call record. A call on hold is
  not ended this way. The 60 seconds cannot be changed by an option yet.

## Ringing and early media

telesto never plays a ringing tone of its own.

- **180 Ringing** is signalling only. It is passed to the caller, and
  the caller's phone makes the ringing sound itself.
- **183 with SDP** is early media. The callee's audio is carried to the
  caller before the answer: an announcement, or the far network's own
  ringing tone.
- **The caller is told once.** Of all the 180s and 183s of a call's
  callees, the caller gets the first, and the first with early media.
  Another goes to it only when a minute has passed since the last, so
  that a proxy before it keeps waiting. A ring group of 100 rings the
  caller once, not 100 times.
- **Reliable provisional responses** (100rel and PRACK) are supported on
  both sides.
- **The first answer wins.** When a call forks and several phones
  answer, the first is joined to the caller, and each later one is
  acknowledged and then sent a BYE.

## Codecs

| Codec | Relayed | Transcoded |
|---|---|---|
| Any codec both sides share | yes | not needed |
| G.711 A-law (PCMA) | yes | to and from µ-law, G.722 and Opus |
| G.711 µ-law (PCMU) | yes | to and from A-law, G.722 and Opus |
| G.722 | yes | to and from G.711 and Opus |
| Opus | yes | to and from G.711 and G.722 |

- **Relay comes first.** A call is transcoded only when the two sides
  share no codec. Relaying costs far less and loses no quality.
- **How a transcoded call is offered.** The INVITE to the callee lists
  the caller's codecs first, then the codecs the server could transcode
  to. A callee that knows one of the caller's codecs picks it, and
  nothing is transcoded.
- **Opus follows what the Opus side asks for** in its SDP:
  `maxaveragebitrate` sets the bitrate, and `usedtx` lets pauses go
  unsent.
- **Opus and packet loss.** When the Opus side says it can use low-rate
  copies (`useinbandfec=1`) and reports loss of 3 % or more, the server
  adds a copy of each speech frame to the next packet. It stops when
  loss falls under 1 %.
- **Key presses survive transcoding.** Telephone events are offered
  beside each codec, so a key pressed on one side arrives on the other
  whatever the two codecs are.
- **The Opus codec is the server's own,** from the
  [aoede](https://github.com/emblaze182/aoede) project.

## Session timers and re-INVITE

- **Session timers** (RFC 4028) are supported on both sides. A re-INVITE
  that asks for an interval below the server's minimum gets 422 with
  Min-SE.
- **A re-INVITE inside a call** is answered by the server for its own
  side. A change of codec or address on one side does not disturb the
  other.
- **A late offer** (an INVITE with no SDP) is supported: the server
  makes the offer, and the caller answers in its ACK.

## Hold

A re-INVITE that puts a side on hold is answered by the server itself,
not passed to the other side. Playing music or another source to the
other side is planned, not built.
