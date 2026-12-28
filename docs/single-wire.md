# SCP, FCP and AFC caller contract

`single-wire-protocols` implements SCP, FCP and Samsung AFC in separate
`scp`, `fcp` and `afc` modules over a caller-owned single-wire PHY on D−.
Shared transport and wire errors live at the crate root; `control` holds
shared request/control errors. SCP output procedures live in `scp::control`.
The caller owns the electrical entry, the line drive and sampling, the clock,
the output measurement and every decision to keep or end an output.

## Entry

Complete BC1.2 entry first: hold D+ at 0.6 V until the charger opens its
D+/D− short and D− falls. Check both lines and default VBUS before sending.
[NXP, slide 22](https://community.nxp.com/pwmxy87654/attachments/pwmxy87654/ftf2016/7/1/MHW-N1922%20Smart%20USB%20Fast%20Charging%20Products.pdf)
describes holding D+ at 0.6 V for this family of protocols. The
[approval draft](https://hbba.sacinfo.org.cn/portal/online/12bebc74402d9eced9cc0440ef6e4f87f204873b3c79b0816c27ef88a54f8416)
also lists a 2.6–3.0 V SCP detection source (Table B.2). Neither source
specifies alternating levels. Keep D+ stable once the charger responds.

For SCP and FCP, `discovery_ping` sends one standalone ping, **not** a
register command (B.3.2). The caller owns the retry schedule.
[Huawei's driver](https://github.com/Huawei-Dev/android_kernel_huawei_kirin970/blob/f99bc558da4d80203fe5a50143f244b27faab1d2/drivers/hwpower/cc_hardware_ic/switch_capacitor/sc8545/sc8545_protocol.c#L416-L450)
waits 82 ms before each group of five and checks status after 10 ms per
attempt. Its [header](https://github.com/Huawei-Dev/android_kernel_huawei_kirin970/blob/f99bc558da4d80203fe5a50143f244b27faab1d2/drivers/hwpower/cc_hardware_ic/switch_capacitor/sc8545/sc8545_protocol.h#L25-L30)
limits discovery to 15 attempts. Stop on a valid ping, then use the
protocol-specific detector: only checked register replies identify the
protocol.

Alternatively, `scp::Detection::discover` and `fcp::Detection::discover`
use the valid discovery reply as the opening ping of the first register
read, sending the command after 1.5 measured UI. Each call makes one
discovery attempt. Only `DiscoveryError::Ping` means discovery failed;
`DiscoveryError::Read` means the link answered but identification failed.
Read retries use fresh opening pings, never a cached clock. If all attempts
fail, the first read error survives silent retries. Local timing and
transport faults take precedence; a valid response still wins. `Timeout`
indicates no opening ping, `ReplyPingTimeout` no ping after the command,
`DataTimeout` incomplete response data and `FinalPingTimeout` no closing
ping. Continue a successful discovery with `poll`; the first read alone is
not an adapter. `next_register()` identifies the address before each read.

For a previously responsive link that fails during identification, the caller
may use `reset_bus` once (B.3.4, Figure B.11). With D+ held at 0.6 V, check
default VBUS and idle D− first. The helper waits 100 UI released, checks D−
low, drives it high for 100 UI (16 ms), then low for one UI before release.
It does not wait for or validate a reply. Recheck the rail and both lines
and start fresh identification with a new ping, never from partial ratings.
Do not reset on a negative reply, for local failures or during output control.

Do not use this discovery sequence for AFC. AFC uses its own
reset pulse on shutdown; releasing D+ alone does not prove default output.

## Transport

- `drive(Some(level))` drives D−; `drive(None)` releases it. Every read and
  write ends released.
- `sample` must return within 8 µs, and a drive may overrun its interval by at
  most 10%, so a 40 µs sync stays inside Table B.4. AFC reuses these physical
  timing guards as an implementation budget, not its transaction framing.
  A quarter-UI hold counts GPIO setup against the nominal interval; setup
  over 4 µs still fails, and the wait is never shorter than 36 µs. Measure
  physical edges separately: a software guard cannot see the exact transition
  inside a GPIO call. After a two-pulse sync the discriminator itself samples
  the first bit at its centre; three pulses still need a separate sample.
- On preemptible hosts, implement `Transport::with_tx_sync` to guard the
  two or three SCP/FCP sync pulses and the edge starting the first bit or
  ping. The following bit or ping counts time spent servicing deferred
  work. Never mask an entire transaction just to protect these edges.
- `Error::is_timing()` distinguishes local failures from bad replies:
  `SlowSample` (input access), `LateSample` (missed receive deadline),
  `LongSync` (quarter UI), `LongPulse` (other driven intervals), or `Timing`
  for older undifferentiated reports.
- `now_us` is monotonic and must not wrap during a transaction; `delay_us`
  waits at least the given time.
- A read takes about 30 ms and must not be preempted for more than a few µs.
  Damaged or unanswered reads get up to three attempts, 100 UI apart.
- Tables B.3/B.4 specify 144–176 µs per bit (UI) and 2304–2816 µs per
  16-UI ping. The 23% receiver clock tolerance is not a new pulse range.
  Allow up to 17 µs of timestamp uncertainty (two samples and the gap
  between them), derive the clock from the ping, and
  wait through five UI on the slowest clock for a response (Figure B.6).
  The terminal requests the bus halfway into the 1–2 UI window (Figure B.12).

## Detection

`scp::Detection::poll` and `fcp::Detection::poll` read one register per call;
`afc::Detection::poll` sends a 5 V request and requires all four slave
pings. The receiver follows the community-hosted `afc_charger_intf.c`
loop: wait one UI before each sample and validate the high-sample count,
including the post-increment upper bound, rather than exact edge widths.
Its 2 ms response-data skip does not require a decodable reply byte.
It does not discover voltage/current ratings. Nominal intervals come from
that driver's constants, not its platform-specific `ndelay` compensation.
Late receive samples fail with `LateSample`; later silence must not relabel a
local timing failure as an invalid adapter ping.
`NotScp` and `NotFcp` mean the charger answered without the protocol. A
`Timeout` before `answered()` means the first read did not complete. It does
not tell whether a charger answered a discovery ping. Other errors leave
support undetermined.

SCP capabilities keep both adjustment-step replies (`0x96` voltage,
`0x97` current). `Step::Ack(byte)` preserves the wire byte, even for a
zero mantissa; `Step::Nack` means a checked negative reply. Damaged
traffic still fails detection. Use `Step::value()` for the usable step in
mV or mA. Neither a zero step nor a rejection permits output control.

## Output sessions

- A session queues work; each `poll` runs one transaction. `set` refuses with
  `Busy` until the queue is empty. A write with a damaged or missing reply
  is retried like a read (Huawei's `SC8545_SCP_RETRY_TIME`, three attempts);
  every value is absolute, so a repeat is harmless, and every write is read
  back. A NACK is an answer and ends the session.
- SCP: `start` enables protocol mode with the charger's D+ protection bit as
  read and temperature protection on, and a 2 s watchdog. Call `refresh` well inside that watchdog. `stop`
  restores ordinary output mode.
- FCP: `start` first reads the latched fault flags (0x28) to clear them;
  `set` and `refresh` fail on any flag set after that. FCP has no watchdog.
  `stop` writes the lowest listed voltage.
- AFC: each `poll` sends the queued request, with up to three attempts.
  Response data is skipped; this path reads no status registers and
  configures no watchdog, so measured VBUS must confirm the output. `stop` queues 5 V,
  but shutdown or an ambiguous output failure should use `afc::reset`, the
  reference driver's 100-UI (16 ms) D− high pulse after a released recovery
  interval, then release D+ and verify default VBUS. The pulse requires no response; it is not proof of 5 V.
- SCP/FCP: after `stop`, poll until not busy, then release D+. On any error,
  write nothing more: release D+ and let the charger's D+ protection (and
  SCP's watchdog) return it to 5 V. Dropping a session performs no I/O.
- SCP and FCP requests are checked against the charger's own ranges, steps,
  rated power and listed voltages; AFC exposes 5 V, 9 V and 12 V request
  choices, not discovered ratings. The caller adds its own envelope and
  confirms from measured VBUS that the output followed and later returned
  to 5 V. Never treat a cleanup timeout as confirmation of default VBUS.

## Passive decoding

`sniff::Decoder::push` takes every D− edge: its time in µs, on a clock that
may wrap, and the new level. Timestamps may lag the edge by up to 8 µs. A
missed edge drops traffic until the next ping. The decoder never drives the
line.
