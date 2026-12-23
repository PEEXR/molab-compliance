# molab Terms: Policy Boundaries

Sources (re-check before relying on edge cases):

- Restrictions on use: https://marimo.io/pages/molab/restrictions (last updated 2026-12-04)
- Storage: https://marimo.io/pages/molab/storage (last updated 2026-08-26)

Each section marks what the page says **verbatim** and what this skill **derives** from it. When a derived rule and the page disagree, the page wins.

## 1. Two enforcement tiers

molab is "designed for interactive computation in the marimo notebook."

**Tier A: account ban without notice ("abuse")**

| Clause (verbatim) | Audit rule |
| --- | --- |
| connecting to remote proxies or otherwise exposing molab compute to outside traffic | `TOS-TUNNEL` |
| file hosting, media serving, or other web service offerings not related to interactive compute with molab | `TOS-ALT-UI` (web servers, model servers bound beyond loopback); `TOS-SERVER` (model servers on loopback only: grey area) |
| reselling, proxying, or re-exposing molab's AI endpoints | manual review |
| circumventing abuse enforcement | `TOS-KEEPALIVE`, `TOS-DETACH`; using another or someone else's account after a ban is manual review (see section 3) |
| mining cryptocurrency | `TOS-ABUSE` (known miner names; other miners need manual review) |
| running denial-of-service attacks | manual review |
| password cracking | `TOS-ABUSE` (hashcat, john and similar; other tools need manual review) |
| creating deepfakes / any kind of subjectively problematic media content | manual review |
| downloading torrents or peer-to-peer filesharing | `TOS-ABUSE` (torrent clients and libraries, aria2 with torrents or magnets; other P2P needs manual review) |
| reselling compute to third parties | manual review |

**Tier B: notebook terminated without warning**

| Clause (verbatim) | Audit rule |
| --- | --- |
| remote control such as by SSH | `TOS-TUNNEL` (forwarding); any SSH server or client session is out of bounds |
| bypassing the marimo editor in favor of an alternative user interface, such as ComfyUI | `TOS-ALT-UI` |
| using notebooks for non-interactive jobs | `TOS-DETACH`, `TOS-KEEPALIVE` |

Termination can still destroy hours of unbanked work. Treat Tier B as non-negotiable too.

## 2. Derived operating rules

These follow from the clauses above. They are this skill's interpretation, not quoted text.

1. **Foreground and visible.** Work runs inside a marimo cell the user can see. No `nohup`, `setsid`, `disown`, `start_new_session=True`, `tmux new -d`, `screen -dm`, `systemd-run`, `at`/`batch`, cron or crontab, systemd units, a `&` that nothing waits for, a `Popen` that is never waited on, `os.fork`, or `daemon=True` worker processes that outlive the cell.
2. **No exposure.** No tunnels (ngrok, cloudflared, localtunnel, bore.pub, serveo, frp, zrok, pinggy, chisel, Tailscale funnel/serve, Gradio share links), no reverse or forward SSH (`ssh -R/-L/-D`), no SOCKS/HTTP proxies, no port publishing.
3. **marimo is the only UI.** No Gradio, Streamlit, ComfyUI, TensorBoard servers, Jupyter, `uvicorn.run`, Flask `app.run`, `python -m http.server`, `socketserver`. Use `mo.ui.*`, `mo.image`, `mo.video` and anywidget inside the notebook.
   - Model servers (vLLM, SGLang, llama-server, Ollama, text-generation-launcher) are a grey area when bound to loopback only and used from inside the notebook. The audit reports them as `TOS-SERVER` (HIGH). Bound to `0.0.0.0`, `::` or a public address they count as web service offerings (`TOS-ALT-UI`, CRITICAL). This split is this skill's judgement, not quoted text.
4. **No serving.** Don't host files or media for outside consumers, and don't run any public web service.
5. **AI endpoints stay inside molab.** Never wrap molab's AI features in an API that others (or other machines) can call.
6. **No keep-alives.** Don't use loops that ping `/api/kernel/*`, run dummy cells, or simulate activity to dodge idle shutdown. Enforcement treats this as circumventing it.
7. **Interactive does not mean short.** A long job is fine if it runs in a visible cell the user started. "Non-interactive" means fire-and-forget or headless batch execution.
8. **Geography.** Accounts from restricted regions are not permitted (list on the page: Afghanistan, Belarus, Burma, Cambodia, CAR, China, Hong Kong, Macau, DR Congo, Cuba, Haiti, Iran, Iraq, Lebanon, Libya, Nicaragua, North Korea, Russia, Somalia, Sudan, Syria, occupied Ukrainian regions, Venezuela, Zimbabwe). Using a VPN to get around this would count as circumventing enforcement (derived). Never suggest it.

## 3. Bans and appeals (verbatim summary)

- Bans can come without notice, and marimo may not share the evidence.
- After suspension there are **14 calendar days** to file an appeal (form linked on the restrictions page). Without an appeal, **the account and its data are permanently deleted.**
- Derived: because a ban deletes everything, bank results off-box continuously. Don't wait for a run to finish.
- Derived: after a ban or suspension, using another account, or someone else's, is likely "circumventing abuse enforcement". The page does not spell this out; the skill treats it as a bannable act. So before launching, ask whether the person was ever banned or suspended. If yes, stop, point to the 14-day appeal and to asking marimo support, and never suggest a workaround (a second account, a borrowed account, a new email, a VPN).

## 4. Storage and persistence (notebooks created after 2026-08-26)

Only these survive a session (verbatim scope):

- **Your code:** `notebook.py` and other source files at any depth.
- **Files uploaded or created through the file browser**, restored to the same path. Files **over 1 GB are not saved** on teardown.
- **`.env`**, written by the Secrets panel.
- **`mo.persistent_cache` files**, under limits that molab can change.

Everything else is scratch and gets cleared on shutdown. That covers model caches, pip installs, build artifacts, checkpoints, `.done` markers and outputs written by code.

Derived consequences:

- Re-run environment setup every session. Never restore box-local `.done` / setup markers from an off-box store, because they would claim that setup ran when the new box has none of it.
- Checkpoints and results must go to storage you own (a Hugging Face repo, S3/GCS through fsspec, Google Drive) as each unit finishes.
- Read large datasets over fsspec instead of copying them in.

## 5. Secrets

- Use the notebook sidebar's **Secrets panel**. marimo writes `.env` and loads it automatically. `.env` is **not forked**, so sharing a notebook doesn't share credentials.
- The file must be named exactly `.env`. `secrets.env` is ordinary data and **is** forked.
- For scratchpad or agent sessions, set credentials through `os.environ` in the scratchpad, never as literals in cells.
- Never paste tokens (`hf_...`, `sk-...`, `MARIMO_TOKEN=...`) into cells, scripts, commit messages or `execute-code.sh` payloads. Audit rule `TOS-SECRET`.

## 6. What a clean scan means

`audit_project.py` reports known patterns. A clean scan means "no known pattern found", not "allowed under the terms". Read the code for these, which the scanner cannot judge:

- **Purpose:** file hosting, media serving, reselling compute or AI endpoints, denial-of-service tools, deepfakes or "subjectively problematic media", reselling compute to third parties.
- **Identity and region:** a banned account, a restricted region, a VPN.
- **Obfuscation:** commands built at run time, downloaded or base64 scripts, other files or packages that start the process.
- **Other ways to run in the background or listen:** `systemctl`, `service`, `docker run -d`, `daemonize`, a `Popen` handed to another function, servers started by a library, anything named in YAML, JSON or TOML.
- **Other tools:** miners, torrent clients and crackers under other names or built from source; ambiguous names (`hydra`, `crunch`) are not matched on purpose.
- **Loopback servers:** whether a server on `127.0.0.1` is only used from inside the notebook.
