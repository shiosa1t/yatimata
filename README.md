<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/yatimata-logo-horizontal-white.svg">
    <img src="assets/logo/yatimata-logo-horizontal-black.svg" alt="Yatimata" width="340">
  </picture>
</p>

<p align="center">
  <b>Open-source hardware vulnerability assessment tool built on Raspberry Pi 5.</b>
</p>

---

Yatimata lets LLMs assess wireless hardware with real radios, inside a scope that a
human wrote and a kernel enforces. LLMs plan the work, drive a Wi-Fi adapter and a
HackRF One, and report findings. They never touch a device directly, and they cannot
step outside the scope: a request that leaves it is refused before it reaches the
hardware, and the refusal goes on the record.

This release is **receive-only**. It captures and analyses; nothing in it transmits.

> [!IMPORTANT]
> Only assess equipment and frequencies you are authorized to test. Rules on receiving
> radio signals differ by country. Check the ones that apply to you.

## Features

- **Enforced scope.** Targets, channels, frequency ranges and time limits are held by
  the kernel. Every request is checked against them, whatever the LLM says.
- **Independent verification.** Planner, worker and verifier are separate sandboxed
  processes, and the verifier is a different LLM. A worker cannot confirm its own
  finding.
- **Full audit trail.** Requests, refusals, results and captures are appended to a
  log, with hashes for stored data.
- **Web console.** A dashboard of projects, a live view of each run, a spectrum / Wi-Fi
  / BLE monitor, and settings. Available in English and Japanese.
- **Guided setup.** Tell the built-in assistant what you want to assess; it drafts the
  project and its scope, and you confirm.
- **Your choice of LLM.** OpenAI subscription (Sign in with ChatGPT), OpenAI API,
  Anthropic API, or any OpenAI-compatible endpoint.

## How it works

An LLM can only emit typed requests. The kernel validates the arguments, checks them
against the scope, builds any capture filter itself, and only then runs the driver.
Credentials stay in a separate gateway process and never reach an LLM, a record or the
browser.

Each project has its own scope, its own records and its own kernel. Radios are shared:
a per-device lock keeps two projects, or a project and the monitor, from driving the
same adapter at once.

## Operations

| Operation | Device | What it does |
| :-- | :-- | :-- |
| `wifi.capture` | Wi-Fi adapter | Captures frames of in-scope BSSIDs on in-scope channels, in monitor mode |
| `sdr.sweep` | HackRF One | Measures power across an in-scope frequency range |
| `sdr.capture` | HackRF One | Records IQ samples inside an in-scope range |
| `ble.scan` | HackRF One | Decodes BLE advertising from one in-scope device; other devices are counted and dropped |
| `pcap.summarize` | none | Summarizes a stored capture |

Every operation carries an effect level. Passive and offline operations run
automatically inside the scope. Anything stronger needs an approval file written by the
operator, and destructive operations are never executed. This release ships passive and
offline operations only.

## Requirements

- Raspberry Pi 5 with Raspberry Pi OS. Other Linux machines with systemd should work;
  the service user needs passwordless `sudo`.
- At least one radio:
  - a USB Wi-Fi adapter with monitor mode (tested with MT7612U), with `iw`, `ip` and `tcpdump`
  - a HackRF One, with `hackrf_info`, `hackrf_sweep` and `hackrf_transfer`
- Rust (`cargo`) and an account with one of the LLM providers above.

## Getting started

**1. Build**

```sh
cargo build --release
mkdir -p bin && cp target/release/yatimata target/release/yati-role bin/
```

**2. Configure the machine**

```sh
bin/yatimata setup
```

This prints a one-time URL on port 61788. Open it (from another PC, forward the port
with `ssh -L 61788:127.0.0.1:61788 <host>`) and fill in three sections: **Devices**,
**Models** and **Monitor**. For the OpenAI subscription, log in with
`sudo bin/yatimata login openai`.

**3. Start the console**

```sh
scripts/up.sh
```

The console is at `http://127.0.0.1:61787/`. To create and start projects from the
screen, set `[console] setup_writes = true` in `config/harness.toml`.

**4. Create a project**

On the dashboard, press **Set up a project with the assistant** and describe the job:

> Call it Lab test. The AP named LabNet, 2.4 GHz.

The assistant asks for anything missing and shows a draft of the project and its scope.
Tick the authorization box and press **Create project**.

**5. Run**

Press **Start** on the project, type a one-line goal, and press **Start run**.

`bin/yatimata help` lists the command-line equivalents.

## Console

| Page | What you see |
| :-- | :-- |
| Dashboard | Projects, their state and run history. Create, start, stop, rename and delete projects; start runs. |
| Run | The machine's interfaces, the targets, calls passed and blocked, findings, timeline, jobs and token usage. |
| Monitor | Live spectrum, nearby Wi-Fi APs and BLE advertisers, within the ranges you allowed. |
| Settings | Devices, LLMs and API keys, language, monitor ranges. Each project has its own scope page. |

The assistant sits on the right of every page. It can explain a run, fill in a settings
form, find an AP by name and draft a project. It cannot save, create or start anything:
the operator presses the button.

The console listens on 127.0.0.1 only. To reach it through a relay on the same machine,
such as Tailscale Serve, add the relay's host name to `[console] hosts`.

## Scope

A project's scope is a small TOML file. You can write it by hand, in project settings,
or let the assistant draft it.

```toml
[targets]
bssid = ["AA:BB:CC:DD:EE:01"]      # access points
mac   = []                         # stations
ble   = []                         # BLE devices

[radio]
band = "2.4GHz"
channels = [1, 6, 11]
sdr_rx_mhz = [[2400.0, 2483.5]]    # ranges the SDR may receive

[limits]
max_effect = "passive"
run_time = "2h"
```

The scope is read once when the project starts, and its hash is recorded with every
run. `config.example/` has commented templates for this and the other settings files.

## Safety

- The scope is written by the operator and cannot be changed by an LLM.
- LLM output is never trusted. Arguments are validated against a schema and the
  scope; capture filters are built by the kernel.
- Frames from equipment outside the scope are not stored.
- Text supplied by a target (SSIDs, BLE names) is truncated, stripped of control
  characters and treated as data.
- Roles run without network access and cannot read the home directory.
- When an LLM refuses on safety grounds, the request is not rephrased and not sent to
  another LLM. It goes to human review.
- The monitor keeps identifiers, names and signal strength in memory only. Frames are
  discarded after parsing and nothing is passed to an LLM.
- Approvals are files written by the operator. No screen and no LLM can write them.

## Status

Yatimata is an early release.

- The receive operations have been exercised on real hardware one by one. A full
  LLM-driven run on the receive-only build has not been exercised end to end.
- The API-key providers are implemented but untested against the live APIs; the OpenAI
  subscription path is the one in daily use.
- `ble.scan` has not been run on real hardware. The monitor uses the same demodulator
  and has.
- Passive findings, such as weak settings, cannot be confirmed mechanically and go to
  human review.
- Not included: transmit operations, cellular analysis, encryption of records at rest.
- Built for a single-operator machine. On a shared host, a local user can exhaust the
  monitor socket, and replacing an API key from Settings is not atomic for gateways
  that are already running.

## License

[Apache-2.0](LICENSE)
