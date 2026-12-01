# Calls and media

[Back to the SIP server manual](README.md)

## A call from start to end

1. The caller's INVITE arrives. `telesto` checks it and answers
   100 Trying.
2. It places the call to `--route`, keeping the user the caller dialled.
   Its INVITE carries the caller's codecs, followed by any codec it
   could transcode them to.
3. Ringing (180) and early media (183 with SDP) are passed back to the
   caller.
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
| 400 | A malformed request, or a dialled user the outgoing INVITE cannot carry as it is |
| 406 | The caller does not accept SDP |
| 415 | A body that is not SDP |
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
  transcodes. Today that is G.711 A-law against µ-law. Other pairs get
  488.
- **SRTP:** offered when the caller offers it, with keys in the SDP
  (SDES). Each side gets its own key.
- **RTCP** is supported on the RTP port only (`rtcp-mux`). The server
  ends each side's RTCP and sends its own.
- **Key presses** (telephone events) pass between the sides. When only
  one side has them, they end at the server.
- **Media timeout:** an answered call whose leg sends nothing for 60
  seconds is ended, with the cause `media_timeout` in its call record. A call on hold is
  not ended this way. The 60 seconds cannot be changed by an option yet.

## Hold

A re-INVITE that puts a side on hold is answered by the server itself,
not passed to the other side. Playing music or another source to the
other side is planned, not built.
