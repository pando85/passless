#![no_main]

use libfuzzer_sys::fuzz_target;
use passless_core::sync::record::SyncRecordV1;
use passless_core::sync::{DeleteBody, PutBody, check_rp, decode_sealed};

fuzz_target!(|data: &[u8]| {
    // The content of a sealed passkey: whoever has the public key can seal anything.
    if let Ok(record) = SyncRecordV1::from_bytes(data) {
        check_rp(record.rp()).expect("a record has a valid site");
        let passkey = record.into_credential(vec![1; 32]);
        SyncRecordV1::new(&passkey, 0).expect("a record has a software key");
    }
    if let Ok(body) = serde_json::from_slice::<PutBody>(data) {
        let _ = check_rp(&body.rp);
        let _ = decode_sealed(&body);
    }
    let _ = serde_json::from_slice::<DeleteBody>(data);
});
