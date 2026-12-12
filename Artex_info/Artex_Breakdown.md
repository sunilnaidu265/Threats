# ARTEX Explained — How an AI Pentester Attacks, End to End

**Repo:** `github.com/BaaRai/ARTEX` · Go · AGPL-3.0 (open-source, dual-use)
**In one line:** ARTEX is a **robot penetration tester** — you point it at a target you're allowed to test, it plans the attack, runs real hacking tools itself, and hands you a report with proof.
**This doc:** written for a threat hunter. Plain language first, then diagrams showing how an attack moves **from the perimeter all the way to endpoints, then lateral movement and data theft** — and what each stage looks like in your logs.

---

## 1. The simple idea

Think of a **manager + a team of field workers**:

- The **manager (planner)** takes the goal ("get into this system") and breaks it into small jobs.
- Each **worker** grabs one job, runs real tools to do it, and reports what it found.
- The manager reads the results, decides the next move, and hands out new jobs.
- Repeat — find something, dig deeper, find more — until it breaks in or runs out of its allowed time/budget.

That loop is the whole product. It's how a real hacking team operates, just automated with an AI brain.

It also **keeps receipts**: it records the exact network request it sent and the response it got back, and staples that proof to every finding. So it never just says "this is vulnerable" — it shows you the evidence.

```
                      ARTEX AUTONOMOUS LOOP
        ┌───────────────────────────────────────────────┐
        │                                                │
        ▼                                                │
   ┌─────────┐   splits goal     ┌──────────────┐        │
   │ PLANNER │ ───into jobs────▶ │ JOB QUEUE     │        │
   │ (brain) │                   │ (intents)    │        │
   └─────────┘                   └──────┬───────┘        │
        ▲                               │ one job        │
        │ reads new findings            ▼                │
        │                        ┌──────────────┐        │
        │                        │   WORKER     │ runs real tools
        │                        │ (the hands)  │ (nmap, nuclei, sqlmap…)
        │                        └──────┬───────┘        │
        │                               │ results +      │
        │                               │ captured proof │
        │                        ┌──────▼───────┐        │
        └──────────────────────  │  NOTEBOOK    │ ───────┘
             "what changed?"      │ (2 graphs)   │  every change
                                  └──────────────┘  wakes the planner
```

The "notebook" is two linked lists: **what exists** (the map of the target) and **what we tried** (every test and its result). Linking them lets ARTEX always know *which parts are tested and what was found there.*

---

## 2. The safety brakes (important, because it's an AI with real exploits)

| Brake | Plain meaning |
|-------|---------------|
| **Approval gate** | Can be forced to ask a human before doing anything risky |
| **Scope rules** | Only touches systems you approved — nothing else |
| **Speed limiter** | Can go slow and quiet instead of hammering the target |
| **Budget cap** | Stops after a set amount of work — can't run forever |
| **Anti-trickery** | Treats anything it reads from the target as *information, not orders* (stops a malicious web page from hijacking the AI) |

---

## 3. How a real attack actually moves — perimeter to endpoint to exfil

This is the mental model that matters most for hunting. An attacker (human **or** an AI like ARTEX) moves through **zones**, getting deeper each step. Here's the full journey:

```
 INTERNET          PERIMETER            DMZ / EDGE         INTERNAL NETWORK           CROWN JEWELS
 (attacker)        (the wall)           (first foothold)   (spread sideways)          (the goal)
    │                                                                                      
    │  ①  RECON & SCAN                                                                     
    ├──────────────▶  firewall / VPN                                                       
    │                 web apps, email                                                      
    │                 exposed RDP                                                          
    │                                                                                      
    │  ②  BREAK THROUGH THE WALL (Initial Access)                                          
    │     phishing email  ───────────▶  ┌───────────┐                                      
    │     or exploit a     exploit RCE  │  WEB /     │                                      
    │     public app       stolen VPN   │  MAIL /    │  = FIRST FOOTHOLD                    
    │     or weak RDP ─────────────────▶│  VPN box   │                                      
    │                                   └─────┬─────┘                                      
    │                                         │                                            
    │  ③  LAND ON AN ENDPOINT (Execution + Persistence)                                     
    │                                         ▼                                            
    │                                   ┌───────────┐                                       
    │                                   │ EMPLOYEE  │  runs malware / web shell             
    │                                   │ LAPTOP or │  installs a backdoor to survive reboot
    │                                   │ SERVER    │  beacons out to attacker (C2)         
    │                                   └─────┬─────┘                                       
    │                                         │                                            
    │  ④  LOOK AROUND + STEAL CREDS (Discovery + Credential Access)                         
    │                                         ▼                                            
    │                          "who am I? what else is here? who's admin?"                 
    │                          dumps passwords from memory (LSASS), tickets, cached creds  
    │                                         │                                            
    │  ⑤  MOVE SIDEWAYS (Lateral Movement)                                                  
    │                                         ▼                                            
    │        ┌──────────┐  reuse creds  ┌──────────┐  reuse creds  ┌──────────────┐        
    │        │  LAPTOP  │ ────────────▶ │ FILE/APP │ ────────────▶ │ DOMAIN       │        
    │        │ (host A) │  PsExec/WMI/  │ SERVER   │  RDP / SMB /  │ CONTROLLER   │        
    │        └──────────┘  RDP/SSH      └──────────┘  pass-the-hash│ (keys to AD) │        
    │                                                              └──────┬───────┘        
    │                                                                     │ owns everything 
    │  ⑥  TAKE WHAT THEY CAME FOR (Collection)                            ▼                 
    │                                               grab files, emails, databases;         
    │                                               stage them into one archive (.zip/.rar)│
    │                                                                     │                 
    │  ⑦  STEAL IT OUT / CAUSE IMPACT (Exfiltration + Impact)             ▼                 
    ◀────────────────────────────────────────────────────── send data back out            
          over the C2 channel, to cloud storage, or hidden in DNS                          
          then maybe: ransomware, delete backups, wipe logs                                
```

### What each stage looks like to YOU (the hunter)

| # | Stage | What the attacker does | Detection / hunt signal |
|---|-------|------------------------|-------------------------|
| ① | **Recon / scan** | Map the perimeter, find exposed services | Burst of external scans; probes to VPN/web/RDP; nuclei/httpx/ffuf fingerprints |
| ② | **Initial access** | Phish, exploit a public app, or use stolen VPN/RDP creds | Web server spawning a shell (`w3wp`→`cmd`); first-ever external logon; exploit URIs; impossible-travel sign-in |
| ③ | **Endpoint foothold** | Run malware/web shell, install persistence, beacon to C2 | Office→PowerShell; new service/scheduled task; beaconing traffic to a new/rare domain |
| ④ | **Discovery + cred theft** | Enumerate the domain, dump passwords/tickets | Bursts of `whoami`/`net group`/`nltest`; **LSASS memory access**; Kerberoasting (4769 RC4) |
| ⑤ | **Lateral movement** | Reuse creds to hop host→host toward the DC | One source → many destinations (4624 type 3/10); `PSEXESVC` service installs; pass-the-hash; DCSync |
| ⑥ | **Collection** | Gather and stage the target data | Mass file reads; `rar/7z a` building one big archive in temp |
| ⑦ | **Exfil + impact** | Send data out; optionally ransomware/wipe | Large outbound to new ASN / cloud storage; big DNS volume; `vssadmin delete shadows` (**escalate now**) |

**The golden rule across all of it:** the deeper the attacker goes, the *quieter and more "normal"* their actions look — because by stage ⑤ they're using **legitimate credentials and built-in tools**, not malware. That's why hunting on **behavior and rarity** (a normal account doing an abnormal thing) beats hunting on known-bad files.

---

## 4. Where ARTEX fits on that chain

ARTEX automates the **left half** — the outside-in part a pentester does against web-facing targets:

```
   ARTEX's strong zone                      (needs creds / internal access)
  ┌──────────────────────────┐    ┌───────────────────────────────────────┐
  │ ① recon   ② initial       │    │ ④ cred theft  ⑤ lateral  ⑥ collect     │
  │ scan      access (web/app)│    │ ⑦ exfil   — deeper post-exploitation   │
  │ ③ exploit public-facing   │    │ chains, as its "durable todolist"      │
  └──────────────────────────┘    │ advances step by step                   │
                                   └───────────────────────────────────────┘
```

- Its **workers** run the recon-and-exploit toolchain: `nmap, nuclei, httpx, katana, ffuf, dalfox (XSS), sqlmap (SQLi)`.
- Its **planner** keeps a **step-by-step attack chain** ("find injection → get creds → move laterally") and only takes the next step once the earlier one succeeded — exactly stages ① → ⑦ above, but automated.
- Every exploit attempt is **recorded as proof**, so a finished ARTEX run is a complete, replayable record of everything that touched your assets.

---

## 5. Spotting an AI-driven attacker like ARTEX

An AI agent attacks differently from a dumb scanner. The tells:

```
  DUMB SCANNER                          AI AGENT (ARTEX-style)
  ────────────                          ──────────────────────
  sprays everything, loud               probes → goes quiet → comes BACK
  same requests to every host           with a targeted follow-up on the
  no "thinking" between steps           exact weak spot it just found
  one tool, fixed pattern               chains tools based on results
                                        can deliberately go slow/jittered
                                        ★ the attacking host is ALSO talking
                                          to an AI service (OpenAI / local
                                          Ollama) WHILE it probes you
```

**The single biggest giveaway:** a host that is **generating scan/probe traffic AND making outbound calls to an LLM API at the same time.** A normal scanner never phones an AI service mid-attack. If you can correlate "this box is scanning target X" with "this box is streaming to an Anthropic/OpenAI/Ollama endpoint," you're very likely looking at an autonomous agent.

Other signals:
- **Toolchain fingerprints** — nuclei/httpx/ffuf/sqlmap user-agents and request shapes; ffuf wordlist brute patterns (`common.txt`, `api.txt`, `params.txt`).
- **Paced, jittered traffic** with 429/503 backoff (ARTEX's "noise governor" can make it low-and-slow).
- **Agentic tempo** — scan, pause, then a precise follow-up against the endpoint a prior probe flagged.
- **Optional ARTEX User-Agent** — operators can tag requests so defenders can confirm a *sanctioned* assessment; if you see it, it's approved.

---

## 6. Two things to remember

1. **ARTEX is a legitimate, dual-use open-source tool** (AGPL-3.0, signed releases) — great for authorized pentesting, and like any such framework it can be abused. Only ever run it against systems you're allowed to test.
2. **It's a preview of AI-powered attackers.** The plan → run-tools → verify → chain-next-step loop is the blueprint adversaries will adopt. Understanding it now means you'll recognize the behavior when it isn't friendly.

---

*Educational architecture walkthrough for defensive understanding. Based on the project's own README/structure, read statically (not cloned, built, or run). The attack-chain diagrams are the general intrusion lifecycle (MITRE ATT&CK phases), shown so you can place ARTEX's automation in context. Verify specifics against the live repo, as the project is active.*
