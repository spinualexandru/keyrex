#![no_main]

use keyrex::otp::Otp;
use libfuzzer_sys::fuzz_target;
use std::time::{Duration, UNIX_EPOCH};

fuzz_target!(|data: (&str, u32)| {
    let (input, seconds) = data;
    // Setup keys and links are pasted from websites, so anything may arrive here.
    let Ok(otp) = Otp::parse(input) else {
        return;
    };
    // Whatever is accepted must give codes, and be the same after saving.
    let now = UNIX_EPOCH + Duration::from_secs(seconds.into());
    let code = otp.code_at(now).expect("accepted setup keys give codes");
    assert!((6..=8).contains(&code.code.len()) && code.seconds_left > 0);
    let json = serde_json::to_string(&otp).unwrap();
    assert!(serde_json::from_str::<Otp>(&json).unwrap() == otp);
});
