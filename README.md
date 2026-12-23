# embedded-charging-protocols-rs

Allocation-free, `no_std`, hardware-independent charging protocol
implementations in Rust. The library owns protocol logic, message framing,
capability validation and guarded state transitions. It never touches
hardware registers, GPIOs, ADC measurements or storage: the physical transport
(PHY adapter), clocks and timers, operating limits and safety policy belong to
the caller.

> **Note:** Quick Charge 2.0 and 3.0 (`qc-protocol`) and USB Power Delivery
> inspection (`pd-protocol`) are implemented, with SCP, FCP and Samsung AFC adapter
> identification and output control (`single-wire-protocols`). Review the
> implementation and validate it on your hardware before relying on it.

## Features

The `pd-protocol` crate (`pd-protocol/`) reads and explains USB PD traffic. It
negotiates nothing; [`pd-stack-rs`](https://github.com/kralonur/pd-stack-rs) is
a full sink and source stack.

- **Packet inspection:** checks framing and CRC of received SOP, SOP' and SOP''
  messages. Extended messages are opt-in and never assembled from Chunks.
- **Passive bus sniffing:** labels and fixed-width text for messages, requests
  and power data objects, for diagnostic displays and logging.
- **Charger information:** decodes extended capabilities, revision, manufacturer,
  source info and status, and, for a battery-powered source, its battery's
  capacity and charge. Every value is the source's claim, not a measurement.
- **Partner identity:** decodes the SOP identity of a port partner, with its UFP
  and DFP capabilities. Absent objects are never invented.
- **Cable discovery:** asks SOP' and SOP'' over a caller-owned transport and
  decodes passive and active cable identities, e-marker ratings (current,
  voltage, USB speed), SVIDs, modes, manufacturer and status.

The `qc-protocol` crate (`qc-protocol/`) provides the Quick Charge 2.0 and
3.0 sink side, and reads requests another device drives:

- **Entry handshake:** times the D+ hold and checks the D− response, telling a
  Quick Charge charger from a plain dedicated charging port or no charger.
  Measured voltages are read against the charger's own comparator limits.
- **Requests:** the D+/D− levels for 5, 9, 12 and 20 V, available only after a
  completed handshake.
- **Quick Charge 3.0 steps:** continuous mode and the 200 mV up/down pulses.
- **Output checks:** whether the measured output followed a request, and a
  probe that reports which voltages, class and steps a charger takes.
- **Request reading:** the Quick Charge 2.0 voltage or 3.0 continuous mode a
  pair of measured D+/D− voltages asks for, as a charger reads it, for
  watching a device that drives Quick Charge itself.

The `single-wire-protocols` crate (`single-wire-protocols/`) provides
separate `scp`, `fcp` and `afc` modules over a shared caller-owned transport.
The crate root exposes `Transport` and wire errors; `control` contains shared
request/control errors, and `sniff` provides passive SCP/FCP decoding.

- SCP read-only detection (`scp`): whitelisted adapter-type and capability registers.
- Explicit voltage/current output control (`scp::control`): requests are checked
  against the adapter's ranges, steps and rated power; every write is
  acknowledged and read back, and retried like a read on a damaged reply;
  the charger's D+ protection bit is kept as read, other protections stay
  enabled and a finite adapter watchdog drops the output if the caller stops
  refreshing.
  One transaction per poll, so a caller stays responsive. No authentication.
- FCP over the same PHY (`fcp`): the adapter's listed output voltages and
  rated power, and setting one of them, written, read back, then applied.
  The adapter's latched fault flags are cleared when a session starts, then
  checked before each change and on every refresh.
- Samsung AFC over the same electrical transport (`afc`), with D+ kept at
  0.6 V: 5 V, 9 V and 12 V requests using AFC-specific framing and 5–20 UI slave
  pings. As in the reference driver, response data is skipped, not required
  to decode as one byte. A 100-UI reset pulse supports safe shutdown; only
  measured VBUS confirms an output or return to 5 V. Detection is not a
  voltage/current capability report.
- SCP/FCP master/slave ping sequencing, source-clock synchronization,
  quarter-UI framing, odd parity, CRC-8 and ACK/NACK validation.
- Modern programmable-mode identification and the two-register legacy
  fallback. A ping alone does not establish SCP support.
- Caller-owned electrical entry, GPIO drive/receive and microsecond clock.
  Damaged or unanswered reads get up to three attempts, each from an idle
  bus; all exits release the data line.
- Passive decoding (`sniff`) of another terminal's traffic from D− edge
  timestamps alone: each byte is re-timed from its own bit periods, parity
  and CRC are checked, and commands are paired with their ACK/NACK replies.
  A transaction names its protocol (FCP or SCP register) and the output
  voltage an accepted write requested. Damaged traffic is dropped until the
  next ping; nothing drives the line.
- Public draft physical-layer and public driver references are cited in
  `single-wire-protocols/src/scp.rs`, `fcp.rs` and `afc.rs`. They are
  references, not certification claims.

## Limitations

- **SCP, FCP and AFC are not hardware-validated.** Simulated wire tests establish encoding
  and failure behavior, not compatibility with a particular adapter or, for
  passive decoding, phone.
  Electrical entry, timing and default-output checks remain caller duties.
- Other proprietary and legacy fast-charging protocols are planned as
  separate workspace members.
- **Quick Charge from public sources:** Qualcomm does not publish the
  specification. Levels and timings come from the USB Battery Charging
  Specification 1.2 and Quick Charge charger IC datasheets, cited in
  `qc-protocol/src/qc2.rs`, `qc-protocol/src/qc3.rs` and
  `qc-protocol/src/lines.rs`. They give no
  device-side pulse widths, so the crate picks one inside the charger's
  filter limits.
- **No PHY included:** the caller implements the transport traits for its
  controller and supplies clocks, deadlines, limits and safety policy. Cable
  discovery expects a stable fixed 5 V contract.

## Documentation

- [SCP, FCP and AFC caller contract](docs/single-wire.md): entry, transport timing, output
  sessions and passive decoding.

## Build and validation

- Current stable Rust toolchain, Rust 2024 edition, Cargo resolver 3.
- `no_std` across all members, with no heap allocation.
- `pd-message` from `pd-stack-rs` is pinned to a Git revision in `Cargo.toml`.

```sh
cargo fmt --all -- --check
cargo check --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo check --workspace --target thumbv7em-none-eabihf --locked
```

## License

This project's original code is dual-licensed under either
[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option
(`MIT OR Apache-2.0`). Third-party material is subject to its own terms.
