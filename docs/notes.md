

---  
# Bugs and Debugging to Note

## `CreateProgram()` debugging and `snarkjs` Not Being Found

```powershell
"C:\Users\Administrator\AppData\Local\Programs\Python\Python311\Lib\subprocess.py", line 1538, in _execute_child  
hp, ht, pid, tid = _winapi.CreateProcess(executable, args,  
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^  
FileNotFoundError: [WinError 2] The system cannot find the file specified
```  

Understanding that the failure being at `CreateProcess()` means that Windows was unable to find the program to run.

- There were not any errors in the arguments for now.
- Normal `snarkjs` works in `cmd` but does not work in the execution here because of a simple reason --


On Windows, `snarkjs` is actually a `.cmd` batch script and not an `.exe`. When `snarkjs` is ran in the terminal, `PowerShell` is smart enough to understand that it is not an `.exe` but actually a `.cmd`

Python's `subprocess()` is stricter and looks for exact executable and does not try the other extensions like `.cmd` for this case. 

### FIX
- We can tell the `subprocess` to use the shell. This is the simplest and most reliable method

- With `shell=True`, subprocess routes through the Windows shell, which does know how to find `snarkjs.cmd`.

```aiignore
def run(cmd):
    subprocess.run(cmd, check=True, shell=True)
```

## Safety and Vulnerabilities when downloading `circomlibjs`

- When downloading `npm install circomlibjs` you may get vulnerabilites that says its required to fix but we can leave this alone

- **What it is:** All 16 CVEs come from `ethers` (a blockchain library) pulled in by `circomlibjs`, but my project only uses its `buildPoseidon()` hash function — the vulnerable blockchain code never runs.
- **Risk level:** None in practice — it's a local dev helper that runs once to write a JSON file; not deployed, not network-facing, not handling untrusted input.
- **Action taken:** Left as-is. Did **not** run `npm audit fix --force`, as it would downgrade circomlibjs to 0.0.8 and risk breaking the Poseidon hash-match with the circuit.

## Creating an Automated Circuit building and running `.py` script

- Initially the code was running with `subprocess.run()` and have `check=True` as an argument, it raises on failure and the later code is entirely skipped
- We remove this to check the code ourselves with `result.returncode` for clean error handling IF circuit input was proven to be FALSE
