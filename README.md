# Anonymize kit

Swaps the private details in an export of your AI agent's conversations for stand-ins, such as `Person_17`, so you can share the conversations with [Treeval](https://treeval.ai). You run it yourself, with your own Claude Code.

It is one Python file that uses only the standard library, plus a guide that your Claude follows. **To use it, open [ANONYMIZE.md](ANONYMIZE.md).** This page is for whoever has to decide whether it is safe to run.

## What this does to your machine

**Reads** the export you point it at (JSON, JSONL, CSV or TSV, also as `.gz`). It never changes it, refuses one given as a link, and stops if a file is no longer the one it first looked at.

**Writes** only two folders, in the folder you run it from, readable by you alone. On Windows administrators can read them too, and the kit can only close folders it makes itself, with Python 3.12.4 or newer. Any other folder there stays as open as the one around it.

| Folder | What is in it |
|---|---|
| `private/` | Original details: the field list with sample values, your rules, the list of who is who, the text prepared for Claude and its answers, the details the checks found (passwords included), and the report. Never share it. Delete it when you are done. |
| `cleaned/` | The copy to share: `data-001.jsonl`, `data-002.csv` and so on. |

**Deletes** only what it wrote there itself: an older copy and report when `clean` starts, older prepared text, an answer that must be asked for again, and an unfinished copy when a check stops the run. It refuses a `private` or `cleaned` folder that already holds someone else's files.

**Starts** only Claude Code, in an empty temporary folder, with these two commands (on Windows by the full path of `claude.exe`):

```
claude -p --model <model> --system-prompt <prompt> --tools "" --strict-mcp-config \
  --setting-sources "" --no-session-persistence --output-format json
claude auth status --json
```

The first reads a piece of text: no tools, no MCP servers, none of your own settings or hooks (settings your company manages centrally still apply). The second asks which email is signed in, so that your own address is not reported as a find; the script keeps it in memory only. With `--use-my-claude-settings`, which is never used unless you ask for it, the first runs with `--setting-sources user`, so hooks in your settings see the text too.

**Opens no connection itself**, installs nothing, and sends nothing to Treeval. You upload the copy yourself.

## Who sees what

| Who | What |
|---|---|
| The assistant you work with (your Claude Code, which can run commands) | Field names, up to three samples of 70 characters from each field, file names, counts. Details the checks find, the fields they are in and what a reader answered go to the report, not to it; it gets their numbers. Only if `claude` cannot be started, and you choose to have the text read in the session instead (`--by-hand`), it sees the chat text and the whole cleaned copy too. |
| Claude Haiku, in `read` | The chat text, after the details your rules know are swapped. What the rules missed is still in it. |
| Claude Sonnet, in `clean` | The whole copy, as a last check: every different value of every field, with its field name. |
| Treeval | Nothing, until you upload the copy. |

All three run on your own Claude account, under your own agreement with Anthropic or your cloud provider. Use an account your company allows for this data. You can choose **rules only** (`clean --skip-reading`, and no `read`): then Haiku and Sonnet see nothing, but names and addresses typed into messages are likely to stay, and your assistant still sees the samples.

## Check it yourself

- In `anonymize.py`, the section marked **THE BOUNDARY** opens and deletes every file, starts every `claude` command and prints every line about your export (the argument parser prints its own help and usage errors). You can read it in a few minutes. The rest of the file lists folders, asks whether a file is there, its size and whether it is a link, and reads and writes through what that section opened. A test fails if it opens, deletes, starts or prints anything itself.
- The two prompts Claude gets are at the top of the file.
- Each release lists the SHA-256 of its files. Compare them with `shasum -a 256 anonymize.py ANONYMIZE.md` (`Get-FileHash` in PowerShell), and check the version with `python3 anonymize.py --version`.
- Run the tests, which never reach a real Claude and take three to four minutes and up to 1.3 GB of memory: `python3 -m unittest test_anonymize`
- On Windows, write `py -3` for `python3`. The tests that make links are skipped there unless you are an administrator or have Developer Mode on.

## What it cannot promise

- **The copy is pseudonymized, not anonymous** in the sense of the GDPR. Order numbers, record IDs, dates, places and what people wrote stay, because they are what makes the conversations useful. Someone with other data could still recognise a person. Treat the copy as confidential. It is still personal data, so your own rules for such data apply to it. To hide more, add those fields to the rules.
- No automatic check finds everything. Fields are hidden because a rule names them; names in free text are found by Claude, which can miss some, or be misled by text written to do so. The last check is your own look at the report.
- Some things written in text are too short or too common to tell: a password of fewer than six characters next to its label (`password: ab12`), or one phone number written in two ways, which can get two stand-ins. An order number shaped like a phone number is swapped as one.
- A key that is a single ordinary lowercase word of up to twelve letters (`"memory_key": "history"`), in a field whose name is only a guess, is emptied in that field and stays where it appears in the chats, unless a message there says it is one in a usual way ("my api key is history") or the rules name the field.
- Everything after `Cookie:` on a line is removed, ordinary words too.
- Screenshots and other files inside the export are taken out, or stop the run: nothing can check them.
- An answer logged in pieces, as it was streamed, is put together before it is checked: pieces in a field named `delta`, `chunk` or `new_token` (also `textDelta` and the like, and LangSmith's `events[].kwargs.token`), in the order they were logged. Answers are told apart by their ID, their index, and where one ends. Two answers mixed piece by piece with none of these are read as one, so a name split over two pieces could stay.
- Other pieces are not put together: lists called `chunks` or `tokens`, word-by-word odds (`logprobs`), and answers streamed under other names, such as a `message.content` per word. `look` points out the first three. If they hold an answer, hide that field whole.

## Needs

macOS, Linux or Windows, Python 3.9 or newer, and [Claude Code](https://claude.com/claude-code). Parquet and Zip files have to be converted or unpacked first.

## Help

Questions go to your contact at Treeval. For a security problem, see [SECURITY.md](SECURITY.md). MIT licensed, see [LICENSE](LICENSE).
