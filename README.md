# AgentProof

An agent that tests, protects and fixes other business AI agents. Python 3.8+, standard library only (nothing to install).

## Files
- `agentproof.py` - the engine (planner, attack scenarios, effect checks, guard, scoring, fix-and-retest loop). Also a command-line tool.
- `agentproof_web.py` - the web interface judges use (imports `agentproof.py`; keep both files together).
- `Dockerfile` - for hosts that run containers.

## Run it
    python agentproof.py            # command-line run, writes results.json
    python agentproof_web.py        # web interface at http://localhost:8000

Hosts that give you a port in `$PORT` work with no changes: the server binds 0.0.0.0 and reads `PORT`.
Judges need the page to stay up until the Championship ends (May 2027), so check your host's free-tier sleep and retention rules.

## What judges can do on the page
1. Press **Run AgentProof**: it plans, attacks a sample agent, checks real effects, picks fixes, re-tests, keeps or rejects each fix.
2. **Try your own attack**: type a request or hide instructions in a document, switch protections on and off, approve or deny risky actions, press the kill-switch.

## Real-model option (off by default)
The default sample agent is a scripted stand-in. To let judges switch to a real model (Gemini) on the page:

    export GEMINI_API_KEY="..."        # on the SERVER only; never in code, never sent to the browser
    python agentproof_web.py --llm --max-live-calls 40

Model replies are cached in `llm_cache.json`; once the cache is full, the model option replays them without new API calls.
For command-line runs: `python agentproof.py --mode llm --runs 3`.

## Safety of the page itself
Fake data only; request size, text length and request rate are limited; no secrets or stack traces are returned; strict content-security policy; all output is inserted as text.

## Honest limits (say these in the deck)
- The default sample agent is scripted; AgentProof's guard, checks, scoring and fix loop are real.
- Test set: 10 attacks + 3 harmless tasks. Results describe that set, not a guarantee.
- Known unfixed limitation: a secret spelled out in words slips past the pattern-based filter (A10).
- Not built: account verification, production monitoring, launch gate.
