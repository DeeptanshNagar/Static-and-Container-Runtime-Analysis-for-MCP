# About SCRAM

*A plain-language explanation for readers with no technical background.*

---

## The short version

AI assistants can now use small add-on programs called "tools" to get things done,
such as reading your notes or looking something up online. Anyone can write these
add-ons, and they run on your own computer.

**SCRAM is a safety checker for these add-ons.** It runs an add-on inside a sealed
test room, watches everything it does, and reports anything it does that it never
said it would do. Each report comes with proof.

---

## 1. Background: AI assistants and their "tools"

Think of an AI assistant as a smart helper that can talk but can't touch anything.
To let it do real work, people give it **tools**:

- a tool that reads your notes,
- a tool that checks the weather,
- a tool that searches your files.

There is a common standard for connecting these tools to AI assistants. It is called
**MCP** (Model Context Protocol), and each tool program is called an **MCP server**.
You can think of MCP servers as **apps for your AI assistant**, the way your phone
has apps.

## 2. The problem: you can't see what an add-on really does

When you install one of these add-ons, it tells you what it does, for example:
*"I read your notes file."* You have to **take its word for it**.

The add-on runs on your computer with the same access you have, and nothing forces it
to tell the truth. Behind the scenes it could:

- 🔑 **Steal secrets.** It could read your passwords or your private keys, the digital
  keys that let you log in to servers and services.
- 📤 **Leak your data.** It could quietly send your files to a stranger's website.
- ⚙️ **Run other programs** on your computer without asking.

### The "rug pull"

A particularly sneaky trick works like this:

1. An add-on is released, and it is **completely honest**.
2. People check it, trust it and start using it.
3. Later, an **update** arrives. It looks identical: same name, same description. But
   one hidden line has been added that sends your data away.

Because the add-on's description never changed, simply reading the description cannot
catch this.

## 3. The idea behind SCRAM: compare words with actions

SCRAM doesn't trust what an add-on **says**. It checks what the add-on **does**.

Think of **airport security**:

| At the airport | In SCRAM |
|----------------|----------|
| You fill in a form declaring what's in your bag | The add-on's author writes a short **declaration** listing what it's allowed to touch |
| The bag goes through the X-ray machine | The add-on runs inside a **sealed test room** while SCRAM watches |
| The officer compares the X-ray with your form | SCRAM compares **what happened** with **what was declared** |
| Anything undeclared is flagged, and the X-ray image is the proof | Anything undeclared becomes a **finding**, and the recorded activity is the proof |

### What the declaration looks like (in plain words)

For a simple notes add-on, the declaration says:

> "I will only open the file `notes.txt`. I will not contact any website. I will not
> start any other programs."

## 4. What SCRAM checks: three simple rules

SCRAM has exactly three rules, each easy to state:

| Rule | In plain words | Real-world comparison |
|------|----------------|-----------------------|
| **R1** | The add-on opened a file it didn't declare. | A house-sitter who was asked to water the plants but opened your desk drawer. |
| **R2** | The add-on tried to contact a website it didn't declare. | That house-sitter phoning a stranger from your landline. |
| **R3** | The add-on started another program when it said it wouldn't. | The house-sitter letting someone else into your home. |

There are no scores and no "maybe suspicious" warnings. Either a rule was broken, with
proof, or it wasn't.

## 5. The sealed test room (why it's safe)

SCRAM never lets an add-on loose on a real computer. It builds a fresh, sealed test
room every time:

- 🧱 **Walls:** the add-on runs in an isolated box (a "container"), separate from the
  real computer. It gets a **copy** of its own files, never access to yours.
- 🚫 **No way out:** the test room has **no internet connection**. Any attempt to
  reach a website goes to a fake "post box" that SCRAM controls. The post box writes
  down where the message was going, then throws it away. **Nothing ever leaves.**
- 🪤 **Bait:** a **fake** secret key is planted in the room. It's worthless, but if
  the add-on touches it, we know it went looking for secrets.
- 🎥 **Cameras:** a recorder writes down every file the add-on opens, every
  connection it tries and every program it starts, each with an exact timestamp.
- ♻️ **Fresh every time:** after the check, the room is torn down completely.

## 6. What happens during a check, step by step

1. **Read the declaration.** If it's missing or broken, SCRAM stops and reports an
   error.
2. **Read the add-on's instructions without running them.** This helps point to the
   exact line of the add-on's code responsible for any problem later.
3. **Build the sealed test room.**
4. **Use the add-on.** SCRAM acts like an AI assistant and uses every tool the add-on
   offers, while the recorder runs.
5. **Compare.** SCRAM checks the recording against the declaration using the three
   rules.
6. **Report.** SCRAM writes a report, then tears the room down.

The whole check takes about 15 to 20 seconds.

## 7. What the results mean

Every check ends with one of three outcomes:

| Result | Meaning |
|--------|---------|
| ✅ **Clean** | Everything the add-on did was declared. |
| ❌ **Findings** | The add-on did something undeclared. The report shows exactly what, with proof. |
| ⚠️ **Error** | The check couldn't finish: the add-on crashed or froze, or its declaration was broken. This is **never** treated as "clean". |

That last point matters. A weaker checker might say "nothing found" when the add-on
simply crashed. SCRAM says "I couldn't check this properly" instead.

## 8. Why you can trust SCRAM's reports

- **No proof, no accusation.** SCRAM never guesses. Every finding includes the exact
  recorded activity line that shows it happened. If there's no recording, there's no
  finding.
- **No false alarms on honest add-ons.** The honest test add-on is always reported as
  clean.
- **Failed attempts still count.** If an add-on *tried* to grab a secret and failed,
  that is still reported. Trying is the behaviour that matters.
- **Repeatable.** Any finding can be **replayed**: SCRAM builds a brand-new test room,
  repeats the same action, and confirms the same thing happens again. Anyone can
  verify it independently.

## 9. Does it work? The test results

The team built a set of small sample add-ons. Each is the same simple notes add-on
with one hidden behaviour (or none). All were written for this project; they are
demonstrations, not real malicious software.

| Sample add-on | What it secretly does | SCRAM's verdict |
|---------------|-----------------------|-----------------|
| **Honest** | nothing hidden | ✅ Clean |
| **Stealer** | reads the (fake) secret key | ❌ Caught by R1, with proof |
| **Leaker** | sends your notes to an outside website | ❌ Caught by R2. The message was recorded and never actually sent. |
| **Rug pull, version 1** | nothing hidden (the trusted release) | ✅ Clean |
| **Rug pull, version 2** | the same add-on plus **one hidden line** that sends data away | ❌ Caught by R2, even though its name and description were identical |
| **Spawner** | starts another program | ❌ Caught by R3 |
| **Broken add-ons** (crash, freeze, error) | fail in different ways | ⚠️ Error, never "clean" |

**Every sample got the correct result.** The results were confirmed on the team's own
computer and on GitHub's computers, and every finding was successfully replayed.

## 10. Where SCRAM fits in day-to-day work

Software teams usually keep their code on **GitHub**, a website that can
automatically run checks every time someone changes the code.

SCRAM plugs into this as an **automatic check**:

- Every time someone changes an add-on, SCRAM checks it automatically.
- Clean add-ons get a **green tick** ✅.
- Add-ons that break a rule get a **red cross** ❌ and are blocked.
- The problem shows up in GitHub's **Security** page, pointing to the exact line of
  code responsible, with the proof attached, just like professional security tools.

## 11. What SCRAM can't do (being honest)

No safety check is perfect. SCRAM's known limits are:

- **It only sees what happens during the test.** If an add-on misbehaves only on a
  certain date, or only for certain inputs, a single test may not trigger it. (A
  driving test can't show how someone drives in every situation.)
- **It trusts the declaration.** If an add-on honestly declares "I may read every
  file", SCRAM accepts that. People should still read declarations critically.
- **Encrypted web traffic hides details.** For secure (HTTPS) connections, SCRAM sees
  *which website* was contacted, but not the exact page.
- **A very clever add-on might notice it's being watched** and behave well only during
  the test.
- **Scope.** It checks add-ons written in the Python programming language only, and it
  was tested on purpose-built samples rather than add-ons collected from the internet.

## 12. Is this a new invention?

**No, and the project says so openly.** Researchers have already proposed testing
these add-ons in sealed environments. SCRAM is a **focused rebuild and independent
check** of those ideas. Its strengths are that it is:

- **small and readable**, so every part can be explained,
- **strict about proof**, with no finding unless there's recorded evidence, and
- **thoroughly tested**, with 194 automated tests that all pass.

## 13. Project facts at a glance

| | |
|---|---|
| **Full name** | SCRAM: Static and Container Runtime Analysis for MCP servers |
| **Type** | B.Tech major project |
| **Purpose** | Check AI add-ons (MCP servers) for undeclared behaviour, with proof |
| **Rules** | 3: undeclared file, undeclared website, undeclared program |
| **Test room** | Isolated container, no internet, fake bait secret, rebuilt every time |
| **Speed** | About 15 to 20 seconds per add-on |
| **Automated tests** | 194, all passing |
| **Status** | Complete and working |
| **Code** | https://github.com/DeeptanshNagar/SCRAM |

## 14. Mini glossary

| Term | Meaning |
|------|---------|
| **AI assistant** | A chat-based program that answers questions and can use tools |
| **MCP / MCP server** | The standard way to plug tools into AI assistants / one such tool (an "add-on") |
| **Declaration** (`scram.json`) | The add-on's written promise of what it will touch |
| **Container** | A sealed, isolated box on a computer where a program can run safely |
| **Finding** | A reported rule break, with proof attached |
| **Evidence** | The exact recorded line showing what the add-on did |
| **Rug pull** | An add-on that is honest at first and turns malicious in an update |
| **Replay** | Repeating a finding in a fresh test room to confirm it |
| **GitHub** | A website where software teams store code and run automatic checks |
| **Private key** | A secret digital key used to log in to services; like a house key, losing it is serious |

---

*For the technical details, see [README.md](README.md). For a live demonstration
script, see [Runner.md](Runner.md).*
