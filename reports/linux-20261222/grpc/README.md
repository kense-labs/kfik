# gRPC cold connection multiplexing

The test ran 16 clients with 20 calls each and then a single connection carrying 48 simultaneous calls. The fixture advertised 64 concurrent streams and counted distinct upstream peers for the burst. See ../baseline/grpc-fanout.log for the four original observations.

The candidate parks siblings on the same service and configuration while the initial SETTINGS are pending, retaining cancellation and first-response deadlines. All 12 runs used one origin connection for the 48-stream burst. All 4,416 calls passed, including body and trailer checks. The log is multiplex.log. This check does not imply one upstream connection when the peer explicitly advertises a lower limit.
