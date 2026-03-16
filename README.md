# memscan — RAM Scanner for Windows

A command-line memory scanner inspired by CheatEngine. It lets you find the
memory address of any in-game (or in-process) variable — health, money,
ammunition, speed, etc. — by scanning the process RAM and narrowing down
candidates through successive value scans.

---

## Requirements

- Windows (uses the Windows API internally)
- Python 3.6 or later
- No external dependencies — only the standard library

---

## Finding the PID of a process

`memscan` accepts either the **process name** (e.g. `game.exe`) or its numeric
**PID**. The process name is usually enough — but if several instances are
running, or you want to be precise, here are three ways to find the PID.

### Option 1 — Task Manager (GUI)

1. Press `Ctrl + Shift + Esc` to open Task Manager.
2. Click the **Details** tab (Windows 10/11).
3. The **PID** column is listed next to every process name.
   If the column is missing, right-click any column header and enable it.

### Option 2 — tasklist (Command Prompt)

```
tasklist /FI "IMAGENAME eq game.exe"
```

Example output:

```
Image Name       PID   Session Name   Session#   Mem Usage
============   =====   ============   ========   =========
game.exe        4812   Console               1   512 000 K
```

To list every running process:

```
tasklist
```

### Option 3 — PowerShell

```powershell
Get-Process -Name game
```

Or to search by partial name:

```powershell
Get-Process | Where-Object { $_.Name -like "*game*" }
```

The `Id` column is the PID.

---

## How to run

Open a **Command Prompt or PowerShell as Administrator** (required for
protected/game processes), then:

```
python memscan.py <process> --type <type> --value <initial_value>
```

### Arguments

| Argument | Description |
|---|---|
| `<process>` | Process name (e.g. `game.exe`) or numeric PID |
| `--type` | Value type (see table below) |
| `--value` | The value currently held by the variable you are looking for |
| `--unaligned` | *(optional)* Scan every byte offset instead of aligned addresses only. Slower but more thorough. |

### Value types

| Type | Size | Range |
|---|---|---|
| `byte` | 1 byte | 0 – 255 |
| `2byte` | 2 bytes | 0 – 65 535 |
| `4byte` | 4 bytes unsigned | 0 – 4 294 967 295 |
| `int` | 4 bytes signed | −2 147 483 648 – 2 147 483 647 |
| `float` | 4 bytes | IEEE-754 decimal (e.g. `3.14`) |

---

## Interactive commands

Once the first scan is done, you enter an interactive session:

| Command | Description |
|---|---|
| `<value>` | **Next scan** — keep only addresses currently holding `<value>` |
| `list [N]` | Show up to N candidates with their live values (default: 20) |
| `count` | Show how many candidate addresses remain |
| `write <addr> <val>` | Patch address `<addr>` (hex) with `<val>` in the target process |
| `reset` | Discard current results and start a fresh full scan |
| `help` | Show the command reference |
| `quit` / `exit` | Exit the tool |

---

## Step-by-step example: finding health in a game

The workflow is the same as CheatEngine's First Scan / Next Scan approach.

**1. Launch the tool with your current health value.**

```
python memscan.py game.exe --type 4byte --value 100
```

```
Target PID : 4812
Handle     : 0x1F4
Scanning… done.
15 234 candidate addresses.
```

There are thousands of addresses holding the value 100 — far too many.
You need to change the value in-game and rescan.

---

**2. Take damage in-game (health drops to 87), then rescan.**

```
> 87
  312 candidate addresses.
```

Every address that did *not* transition from 100 → 87 has been eliminated.

---

**3. Take more damage (health → 74), rescan again.**

```
> 74
  3 candidate addresses.
```

---

**4. Keep rescanning until only one (or very few) addresses remain.**

```
> 68
  1 candidate address.
```

---

**5. Inspect the surviving address.**

```
> list
  [1]  0x000000431A2B3C4D  =  68
```

---

**6. Optionally patch the value (e.g. set health to 9999).**

```
> write 0x431A2B3C4D 9999
  Written 9999 → 0x000000431A2B3C4D
```

---

## Tips

- **Run as Administrator.** Most games and protected processes block memory
  access from non-elevated processes. Right-click your terminal and choose
  *Run as administrator*.

- **Pick the right type.** If the game stores health as a decimal number
  (e.g. `87.5`) use `float`. If it is a whole number use `4byte` or `int`.
  When unsure, try `4byte` first — it is the most common.

- **Use `reset` to hunt a different variable.** Once you have found health,
  type `reset`, enter the current ammo count, and repeat the scan cycle for
  ammunition without restarting the tool.

- **Use `--unaligned` as a last resort.** Aligned scanning (the default) is
  10–100× faster and finds virtually all variables. Only add `--unaligned`
  if repeated rescans leave zero results.

- **Integer values can be entered in hex.** For types other than `float` you
  can write `0xFF` or `0x1A` as the search value.
