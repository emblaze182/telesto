/// Parser limits, set when configuration loads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_datagram: usize,
    pub max_stream_message: usize,
    pub max_body: usize,
    pub max_header_line: usize,
    pub max_headers: usize,
    pub max_via_values: usize,
    pub max_route_values: usize,
    pub max_uri: usize,
    pub max_call_id: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_datagram: 16 * 1024,
            max_stream_message: 64 * 1024,
            max_body: 32 * 1024,
            max_header_line: 8 * 1024,
            max_headers: 128,
            max_via_values: 70,
            max_route_values: 16,
            max_uri: 2 * 1024,
            max_call_id: 256,
        }
    }
}
