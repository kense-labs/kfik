import kgateway from "..";
import std;
import os;

let RECORDS = 100000;

thread_fn check_uploads(worker: u64) {
    var frame: u8[>..] = [];
    let deadline = clock_ns() + 20000000000;
    for i in RECORDS {
        frame.clear();
        while kgateway::worker_upload_recv(worker, frame) == 0 {
            if clock_ns() >= deadline { return; }
        }
        let size = if i % 2 == 0 { 64 } else { 512 };
        if frame.len != size { return; }
        for j in size {
            if frame[j] != ((i >> (8 * (j % 4))) & 255) as! u8 { return; }
        }
    }
    let _ = kgateway::worker_inbox_send_result(worker, "ordered");
    kgateway::worker_inbox_notify_completion(worker, 0);
}

fn main() {
    let worker = kgateway::worker_inbox_open();
    assert(worker != 0);
    defer kgateway::worker_inbox_free(worker);
    let consumer = thread_spawn_contained(check_uploads, worker);
    print("consumer id ", consumer, "\n");
    let deadline = clock_ns() + 20000000000;
    var frame: u8[512] = [0; 512];
    for i in RECORDS {
        let size = if i % 2 == 0 { 64 } else { 512 };
        for j in size { frame[j] = ((i >> (8 * (j % 4))) & 255) as! u8; }
        while kgateway::worker_upload_send(worker, frame[..size]) == 0 { assert(clock_ns() < deadline); }
    }
    assert(thread_wait(consumer));
    var result: u8[>..] = [];
    assert(kgateway::worker_inbox_take_result(worker, result));
    assert(kgateway::bytes_eq(result, "ordered"));
    print("PASS 100000 ordered concurrent upload frames with inline and heap storage\n");
}
