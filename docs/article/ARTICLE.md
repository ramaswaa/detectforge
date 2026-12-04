# Can You Trust an AI-Written Detection Rule Before It Hits Production?

### An LLM agent that writes SIEM detection rules, and the replay tests, gate and human sign-off that decide whether a rule ships

> *A brain-friendly walkthrough of DetectForge. Plenty of pictures, a few puzzles, some arguing. Allow about 15 minutes.*

---

## The problem: fast to write, costly to get wrong

Security teams are starting to let LLMs draft detection rules. It's fast, and the rules look convincing. But a bad rule fails in one of two expensive ways:

- 🔕 **It stays silent.** The attack happens, the rule doesn't fire, and you find out in the incident review.
- 🔔 **It never shuts up.** It fires on normal CI/CD, admin and developer activity. The SOC learns to ignore it, then disables it.

Both kinds of rule look fine in a demo. So the question a detection lead actually has to answer is:

> 🧠 **Think about it**
>
> An LLM reads a threat advisory and writes a SIEM rule for it. The rule looks great, and it even catches every attack in your test logs.
>
> **How do you know it will catch the *next* attack?**

If your answer was "I'd test it on more logs," you're on the right track. Then the hard question becomes: *which logs, and who gets to see them?*

That question is what this whole project is about.

---

## Meet the cast

![DetectForge architecture, animated](img/architecture.svg)

There are five characters, and each one has exactly one job:

| Character | Job | Trusts the LLM? |
|---|---|---|
| `guardrails.py` | quarantines prompt injection, redacts secrets | ❌ |
| `agent.py` | the LLM: drafts a Sigma rule, tests it, revises it | (it *is* the LLM) |
| Replay sandbox | runs a rule against **dev** events and reports what it caught | ❌ |
| `gate.py` | grades the final rule on **held-out** events it has never seen | ❌ |
| Human | signs off on a gate-signed (HMAC) bundle | ❌ |

> ✏️ **Notice anything?** Only one box in the system trusts the LLM, and it's the LLM.

---

## Chapter 1: The rule that looked perfect

Here's what really happened in an early run. The advisory (an AWS `iam:PassRole` + Lambda backdoor) said, roughly:

> *"…to execute arbitrary code under over-privileged execution roles **such as** `prod-admin-exec` or `*-admin-*` roles. … Legitimate deployments originate exclusively from the corporate CI/CD role…"*

The agent wrote a rule that required an `admin` role and replayed it on the dev events. It missed one attack, where the role was `svc-poweruser-exec`. So it "fixed" the rule (simplified here):

```yaml
detection:
  selection:
    eventName|startswith: CreateFunction20150331
    requestParameters.roleArn|re: '.*(admin|poweruser).*'   # ← 🖊️ "poweruser"? it just copied the answer
  condition: selection
```

The rule now scored 100% on dev. **Five out of five runs were dev-clean. Zero out of five passed held-out.**

> ⚠️ **Watch it!**
>
> The agent wasn't detecting *the behaviour* ("someone passed a privileged role to a new function"). It was memorising *the answers* ("the roles I've been shown"). Give a model per-event feedback and it will happily patch one event at a time.

> ✏️ **Grab a pencil**
>
> Which of these generalises to the attack nobody has shown you yet?
>
> 1. `roleArn|re: '.*(admin|poweruser).*'`
> 2. `roleArn|contains: 'admin'`
> 3. Alert on every `PassRole` to Lambda **except** from the documented CI/CD role the advisory calls legitimate.
>
> <details><summary>Answer (no peeking)</summary>
>
> **3.** The advisory's "such as" list was a set of *examples*, not a complete list. The thing it actually defines is the *legitimacy boundary* (the CI/CD role), so the rule should alert on everything outside it. Options 1 and 2 only catch roles somebody already wrote down.
> </details>

---

## Chapter 2: The loop, and the two locks on it

![The agent loop, animated](img/agent-loop.svg)

The fix wasn't a cleverer prompt. Prompts are suggestions; **the harness makes the rules.**

**Lock #1: a hidden check.** The agent's dev events are split by a stable hash of each event ID:

- **visible (≈ 2/3):** the agent sees which events it got wrong
- **hidden (≈ 1/3):** the agent sees *only counts*: "missed 2/3 malicious, flagged 0/4 benign"

Patching `poweruser` fixes a visible miss, but it does nothing for the hidden attacks, which use roles the agent has never seen. The only way to pass both is to generalise.

**Lock #2: the harness decides when the agent is done.**

```python
def candidate_rank(result, index):
    return (
        compiles_safely,                # ← 🖊️ broken YAML always loses
        result["ready_to_submit"],      # ← 🖊️ visible clean AND hidden check passed
        -(visible_err + hidden_err),    # ← 🖊️ fewer mistakes on dev
        index,                          # ← 🖊️ tie? prefer the later attempt
    )
```

- If the agent says "I'm done" before `ready_to_submit: true`, it gets a **nudge** and goes back into the loop.
- If it runs out of turns (12), it submits the **best** rule it tested, not the last one.

Notice that every signal in `candidate_rank` comes from dev data. Held-out data never gets anywhere near this function.

### There are no silly questions

**Q: Why not just show the agent all the dev events?**
A: We did. That's when it learned to memorise. Hiding part of the data from your own student is just good teaching.

**Q: Couldn't the prompt just say "please validate before finishing"?**
A: It did! In one run, gpt-4.1 still called the validator **zero times** in 11 of 25 runs. Writing an instruction in the prompt doesn't make the model follow it. Code is what enforces it.

**Q: Why "best, not last"?**
A: Agents sometimes make a good rule worse on their final try. Re-selecting from rules the agent had *already* tested (no new API calls) lifted gpt-4.1-mini from 13/25 to 16/25.

---

## Chapter 3: Keeping the exam secret

![Held-out sets get retired once looked at](img/heldout-retirement.svg)

This is the part most agent demos skip, and it's the part that matters most.

The gate grades **only** on held-out events. Once I'd looked at *why* rules missed held-out events and changed a prompt because of it, that held-out set had become a study guide. So it was retired:

- **v2:** its misses were analysed, so it was promoted to dev, where the agent can practise on it.
- **v3:** retired. Three of its items were unfair to the advisory text, which was my mistake as the test writer.
- **v4:** graded the main benchmark, then retired.
- **v5:** written before any rule was graded on it. Only its totals have ever been looked at, never the per-event misses.

> ⚠️ **Watch it!**
>
> "I tuned my prompt until the test passed" is the AI version of studying the answer key. Your benchmark number then measures *you*, not the model.

---

## Late-night debate: Single-Shot vs. The Agent

> *Tonight's guests: one prompt that writes a rule in one go, and an agent that writes, tests and rewrites.*

**Single-Shot:** I'm one API call. I cost about two cents. Give me the schema, the existing rules and some benign samples, and with gpt-4.1 I passed 14 out of 25.

**Agent:** And I passed 17.

**Single-Shot:** With 25 runs each, 17 vs 14 is a coin flip with extra steps. p ≈ 0.56. And you cost ten times as much.

**Agent:** Fine, but put us both on the small model. You got **10 out of 75**, even with a compile-fix retry. I got **40 out of 75**.

**Single-Shot:** …

**Agent:** That's p < 0.001. On a smaller model, testing your own work isn't a luxury. It's the whole game.

**Single-Shot:** Shell command lines, though.

**Agent:** …we don't talk about shell command lines. (1 in 15.)

---

## Chapter 4: The numbers

![Results, animated](img/results.svg)

| Arm | gpt-4.1-mini, held-out v5 (75 runs) | gpt-4.1, held-out v4 (25 runs) |
|---|---|---|
| Naive prompt | 0/75 | 2/25 |
| + context | 7/75 | 14/25 |
| + compile-fix retry | 10/75 | 12/25 |
| **Agent loop** | **40/75** | **17/25** |

A **pass** means the rule caught 100% of held-out attacks, flagged 0 held-out benign events, used no invented field names, and had no critical guardrail finding.

**What this says:**
- **Context does most of the work for a strong model.** Give gpt-4.1 the schema and examples and one prompt gets most of the way.
- **The loop matters a lot for a small model:** 40 vs 10, with a statistically clear gap.
- **The compile-fix retry adds little.** Fixing YAML isn't the hard part; detecting the *right behaviour* is.

**What it doesn't say:**
- The corpus is small and synthetic: 38 events per scenario across 5 scenarios.
- Six of the mini agent's runs died because the API account ran out of credits. They're counted as failures, so 40/75 slightly *understates* the agent.
- Nobody measured time saved versus a human detection engineer.

---

## Where it still falls over

- **SCN-04 (stealing `.env` files via the shell):** 1 pass in 15. Command lines are messy. The agent over-matches things like `source .env` or under-matches `base64`-wrapped variants.
- **SCN-05 (KMS key-policy tampering):** the agent writes regexes that depend on the exact JSON layout of a policy, and real policies don't have a fixed layout.
- **Approval signing is symmetric.** The gate signs each bundle with HMAC-SHA256 and `verify` checks it before deploy, so nobody without the key can quietly edit a rule. But one shared key signs both the gate and the approver, and it still can't prove *who* approved the rule. Production needs per-person asymmetric signatures.

---

## 🎯 Bullet points

- An LLM that writes rules is easy. **Knowing a rule is good** is the actual project.
- Grade on data the model has **never** seen. Once you've analysed it, **retire it**.
- Per-event feedback teaches memorisation. **Hide part of dev** and report only counts.
- **The harness, not the prompt,** decides when the agent is finished, and it submits the **best** rule, not the last.
- Always run a **single-shot + context** baseline. Sometimes it's 90% of the agent for 10% of the cost.
- Repeat every run and test for significance. **Five runs can't tell 17 from 14.**
- No rule reaches the SIEM without a **human**.

---

## Try it yourself

```bash
git clone https://github.com/ramaswaa/detectforge.git && cd detectforge
.venv/bin/pytest -v tests                              # 73 tests, no API key needed
PYTHONPATH=src .venv/bin/python -m detectforge.cli demo  # offline reference run
./run_eval.sh                                            # live benchmark (needs OPENAI_API_KEY; costs money!)
```

More detail is in the [README](../../README.md).

---

<sub>About the pictures: the diagrams are animated SVGs. The handwritten notes use your system's handwriting font (Bradley Hand on macOS, Segoe Print on Windows), with a fallback to any cursive font. No external fonts or scripts are loaded, so they render inside GitHub.</sub>
