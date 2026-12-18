#![no_main]
//! Framing and every body parser. A body that parses must encode back to
//! exactly the bytes received: one valid byte string per document.
use koi_certmesh_fuzz::document::{self, DocType, Envelope, Head, Request, Roster, Stamp};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = Head::peek(data);
    let _ = document::authority_slice(data);
    if let Ok(r) = Roster::parse(data) {
        assert_eq!(r.encode(), data);
    }
    if let Ok(s) = Stamp::parse(data) {
        assert_eq!(s.encode(), data);
    }
    if let Ok(q) = Request::parse(data) {
        assert_eq!(q.encode(), data);
    }
    if let Ok(e) = Envelope::split(data) {
        let rebuilt = document::frame(e.doc_type, e.body, e.attestations.clone());
        assert_eq!(rebuilt, data);
        let _ = match e.doc_type {
            DocType::Roster => Roster::parse(e.body).map(|_| ()),
            DocType::Stamp => Stamp::parse(e.body).map(|_| ()),
            DocType::Request => Request::parse(e.body).map(|_| ()),
        };
    }
});
