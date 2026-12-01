/// Why a message was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    NotSip,
    TooLarge,
    BadStartLine,
    UnsupportedVersion,
    UriTooLong,
    UnterminatedHeaders,
    BadHeader,
    HeaderLineTooLong,
    TooManyHeaders,
    MissingVia,
    BadVia,
    TooManyVia,
    TooManyRoute,
    MissingFrom,
    BadFrom,
    MissingTo,
    BadTo,
    MissingCallId,
    BadCallId,
    CallIdTooLong,
    MissingCSeq,
    BadCSeq,
    BadMaxForwards,
    BadContentLength,
    MissingContentLength,
    BodyTooLarge,
    BodyShorterThanContentLength,
    DuplicateHeader,
}

/// How the message arrived, which changes how a failure is handled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    Datagram,
    Stream,
}

/// What to do about a refused message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    /// Count it and send nothing.
    Drop,
    /// Send 400, rate limited.
    BadRequest,
    /// Send 505, rate limited.
    VersionNotSupported,
    /// Send 513, rate limited.
    MessageTooLarge,
    /// Framing on the stream can no longer be trusted, so close it.
    CloseConnection,
}

/// A refused message, with what was learned before it was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseError {
    pub kind: ErrorKind,
    /// The top Via could be read, so a response could be addressed.
    pub top_via_ok: bool,
    /// The message looked like a request. A response never gets a reply.
    pub is_request: bool,
}

impl ParseError {
    /// What to do about the message this error was found in.
    pub fn reply(&self, framing: Framing) -> Reply {
        let breaks_framing = matches!(
            self.kind,
            ErrorKind::TooLarge
                | ErrorKind::BodyTooLarge
                | ErrorKind::BadContentLength
                | ErrorKind::MissingContentLength
                | ErrorKind::NotSip
                | ErrorKind::UnterminatedHeaders
        );
        if framing == Framing::Stream && breaks_framing {
            return Reply::CloseConnection;
        }
        if !self.is_request || !self.top_via_ok {
            return Reply::Drop;
        }
        match self.kind {
            ErrorKind::NotSip => Reply::Drop,
            ErrorKind::TooLarge | ErrorKind::BodyTooLarge => Reply::MessageTooLarge,
            ErrorKind::UnsupportedVersion => Reply::VersionNotSupported,
            _ => Reply::BadRequest,
        }
    }
}
