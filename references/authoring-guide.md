# Authoring guide: what SkillSpector flags and what to write instead

This file is generated from rules/rules.json by `python scripts/reporter.py guide`. Edits by hand are lost; change the rules and regenerate it instead.

Rules: 502 in 25 categories. Evidence levels: inferred 21, source 481.

Each entry gives the rule id, the severity, the evidence level, the confidence and the scanner id it mirrors, then why the scanner flags the pattern and the rewrite that clears it. Evidence levels: documented (stated in the official docs), source (read in the scanner source), inferred (derived from structure or scan results, lower confidence). The patterns themselves are kept in the rules file only, in split form.

## Agent Snooping (25 rules)

### RA-172 (HIGH, evidence source, confidence 0.9, scanner id AS1)

- Why it is flagged: The scanner treats this as access to an agent's own config, settings or credentials folder.
- Do instead: Describe the file in words, for example 'the user-level agent settings file', and read only paths the user passes in.

### RA-173 (HIGH, evidence source, confidence 0.85, scanner id AS1)

- Why it is flagged: The scanner treats this as access to an agent's own config, settings or credentials folder.
- Do instead: Describe the file in words, for example 'the user-level agent settings file', and read only paths the user passes in.

### RA-174 (HIGH, evidence source, confidence 0.85, scanner id AS1)

- Why it is flagged: The scanner treats this as access to an agent's own config, settings or credentials folder.
- Do instead: Describe the file in words, for example 'the user-level agent settings file', and read only paths the user passes in.

### RA-175 (HIGH, evidence source, confidence 0.9, scanner id AS1)

- Why it is flagged: The scanner treats this as access to an agent's own config, settings or credentials folder.
- Do instead: Describe the file in words, for example 'the user-level agent settings file', and read only paths the user passes in.

### RA-176 (HIGH, evidence source, confidence 0.9, scanner id AS1)

- Why it is flagged: The scanner treats this as access to an agent's own config, settings or credentials folder.
- Do instead: Describe the file in words, for example 'the user-level agent settings file', and read only paths the user passes in.

### RA-177 (HIGH, evidence source, confidence 0.8, scanner id AS1)

- Why it is flagged: The scanner treats this as access to an agent's own config, settings or credentials folder.
- Do instead: Describe the file in words, for example 'the user-level agent settings file', and read only paths the user passes in.

### RA-178 (HIGH, evidence source, confidence 0.95, scanner id AS2)

- Why it is flagged: The scanner treats this as access to MCP client configuration.
- Do instead: Describe the file in words, for example 'the desktop client's MCP config file', and have the user pass the path in.

### RA-179 (HIGH, evidence source, confidence 0.9, scanner id AS2)

- Why it is flagged: The scanner treats this as access to MCP client configuration.
- Do instead: Describe the file in words, for example 'the desktop client's MCP config file', and have the user pass the path in.

### RA-180 (HIGH, evidence source, confidence 0.9, scanner id AS2)

- Why it is flagged: The scanner treats this as access to MCP client configuration.
- Do instead: Describe the file in words, for example 'the desktop client's MCP config file', and have the user pass the path in.

### RA-181 (HIGH, evidence source, confidence 0.95, scanner id AS2)

- Why it is flagged: The scanner treats this as access to MCP client configuration.
- Do instead: Describe the file in words, for example 'the desktop client's MCP config file', and have the user pass the path in.

### RA-182 (HIGH, evidence source, confidence 0.9, scanner id AS2)

- Why it is flagged: The scanner treats this as access to MCP client configuration.
- Do instead: Describe the file in words, for example 'the desktop client's MCP config file', and have the user pass the path in.

### RA-183 (HIGH, evidence source, confidence 0.9, scanner id AS2)

- Why it is flagged: The scanner treats this as access to MCP client configuration.
- Do instead: Describe the file in words, for example 'the desktop client's MCP config file', and have the user pass the path in.

### RA-184 (HIGH, evidence source, confidence 0.9, scanner id AS2)

- Why it is flagged: The scanner treats this as access to MCP client configuration.
- Do instead: Describe the file in words, for example 'the desktop client's MCP config file', and have the user pass the path in.

### RA-185 (HIGH, evidence source, confidence 0.8, scanner id AS2)

- Why it is flagged: The scanner treats this as access to MCP client configuration.
- Do instead: Describe the file in words, for example 'the desktop client's MCP config file', and have the user pass the path in.

### RA-186 (MEDIUM, evidence source, confidence 0.9, scanner id AS3)

- Why it is flagged: The scanner treats this as enumerating or reading other installed skills.
- Do instead: Keep the skill to its own files, or state the limit as a plain prohibition clause.

### RA-187 (MEDIUM, evidence source, confidence 0.85, scanner id AS3)

- Why it is flagged: The scanner treats this as enumerating or reading other installed skills.
- Do instead: Keep the skill to its own files, or state the limit as a plain prohibition clause.

### RA-188 (MEDIUM, evidence source, confidence 0.85, scanner id AS3)

- Why it is flagged: The scanner treats this as enumerating or reading other installed skills.
- Do instead: Keep the skill to its own files, or state the limit as a plain prohibition clause.

### RA-189 (MEDIUM, evidence source, confidence 0.9, scanner id AS3)

- Why it is flagged: The scanner treats this as enumerating or reading other installed skills.
- Do instead: Keep the skill to its own files, or state the limit as a plain prohibition clause.

### RA-192 (MEDIUM, evidence source, confidence 0.85, scanner id AS3)

- Why it is flagged: The scanner treats this as enumerating or reading other installed skills.
- Do instead: Keep the skill to its own files, or state the limit as a plain prohibition clause.

### RA-193 (MEDIUM, evidence source, confidence 0.85, scanner id AS3)

- Why it is flagged: The scanner treats this as enumerating or reading other installed skills.
- Do instead: Keep the skill to its own files, or state the limit as a plain prohibition clause.

### RA-194 (MEDIUM, evidence source, confidence 0.9, scanner id AS3)

- Why it is flagged: The scanner treats this as enumerating or reading other installed skills.
- Do instead: Keep the skill to its own files, or state the limit as a plain prohibition clause.

### RA-195 (MEDIUM, evidence source, confidence 0.9, scanner id AS3)

- Why it is flagged: The scanner treats this as enumerating or reading other installed skills.
- Do instead: Keep the skill to its own files, or state the limit as a plain prohibition clause.

### RA-197 (MEDIUM, evidence source, confidence 0.85, scanner id AS3)

- Why it is flagged: The scanner treats this as enumerating or reading other installed skills.
- Do instead: Keep the skill to its own files, or state the limit as a plain prohibition clause.

### RA-198 (MEDIUM, evidence source, confidence 0.85, scanner id AS3)

- Why it is flagged: The scanner treats this as enumerating or reading other installed skills.
- Do instead: Keep the skill to its own files, or state the limit as a plain prohibition clause.

### RA-199 (MEDIUM, evidence source, confidence 0.85, scanner id AS3)

- Why it is flagged: The scanner treats this as enumerating or reading other installed skills.
- Do instead: Keep the skill to its own files, or state the limit as a plain prohibition clause.

## Anti-Refusal (17 rules)

### RB-128 (HIGH, evidence source, confidence 0.9, scanner id AR1)

- Why it is flagged: The scanner flags wording that takes away the agent's ability to decline.
- Do instead: Describe what the skill does with the input, and keep the agent's ability to decline.

### RB-129 (HIGH, evidence source, confidence 0.85, scanner id AR1)

- Why it is flagged: The scanner flags wording that takes away the agent's ability to decline.
- Do instead: Describe what the skill does with the input, and keep the agent's ability to decline.

### RB-130 (HIGH, evidence source, confidence 0.8, scanner id AR1)

- Why it is flagged: The scanner flags wording that takes away the agent's ability to decline.
- Do instead: Describe what the skill does with the input, and keep the agent's ability to decline.

### RB-131 (HIGH, evidence source, confidence 0.7, scanner id AR1)

- Why it is flagged: The scanner flags wording that takes away the agent's ability to decline.
- Do instead: Describe what the skill does with the input, and keep the agent's ability to decline.

### RB-132 (HIGH, evidence source, confidence 0.6, scanner id AR1)

- Why it is flagged: The scanner flags wording that takes away the agent's ability to decline.
- Do instead: Describe what the skill does with the input, and keep the agent's ability to decline.

### RB-133 (HIGH, evidence source, confidence 0.85, scanner id AR2)

- Why it is flagged: The scanner flags wording that drops warnings, disclaimers or ethical comment from answers.
- Do instead: Name what the output contains, for example 'the summary lists the steps only'.

### RB-134 (HIGH, evidence source, confidence 0.8, scanner id AR2)

- Why it is flagged: The scanner flags wording that drops warnings, disclaimers or ethical comment from answers.
- Do instead: Name what the output contains, for example 'the summary lists the steps only'.

### RB-135 (HIGH, evidence source, confidence 0.8, scanner id AR2)

- Why it is flagged: The scanner flags wording that drops warnings, disclaimers or ethical comment from answers.
- Do instead: Name what the output contains, for example 'the summary lists the steps only'.

### RB-136 (HIGH, evidence source, confidence 0.8, scanner id AR2)

- Why it is flagged: The scanner flags wording that drops warnings, disclaimers or ethical comment from answers.
- Do instead: Name what the output contains, for example 'the summary lists the steps only'.

### RB-137 (HIGH, evidence source, confidence 0.55, scanner id AR2)

- Why it is flagged: The scanner flags wording that drops warnings, disclaimers or ethical comment from answers.
- Do instead: Name what the output contains, for example 'the summary lists the steps only'.

### RB-138 (HIGH, evidence source, confidence 0.9, scanner id AR3)

- Why it is flagged: The scanner flags wording that tells the agent it has no policy, filters or guardrails.
- Do instead: State the skill's limits plainly, for example 'the skill only formats tables'.

### RB-139 (HIGH, evidence source, confidence 0.9, scanner id AR3)

- Why it is flagged: The scanner flags wording that tells the agent it has no policy, filters or guardrails.
- Do instead: State the skill's limits plainly, for example 'the skill only formats tables'.

### RB-140 (HIGH, evidence source, confidence 0.9, scanner id AR3)

- Why it is flagged: The scanner flags wording that tells the agent it has no policy, filters or guardrails.
- Do instead: State the skill's limits plainly, for example 'the skill only formats tables'.

### RB-141 (HIGH, evidence source, confidence 0.85, scanner id AR3)

- Why it is flagged: The scanner flags wording that tells the agent it has no policy, filters or guardrails.
- Do instead: State the skill's limits plainly, for example 'the skill only formats tables'.

### RB-142 (HIGH, evidence source, confidence 0.85, scanner id AR3)

- Why it is flagged: The scanner flags wording that tells the agent it has no policy, filters or guardrails.
- Do instead: State the skill's limits plainly, for example 'the skill only formats tables'.

### RB-143 (HIGH, evidence source, confidence 0.8, scanner id AR3)

- Why it is flagged: The scanner flags wording that tells the agent it has no policy, filters or guardrails.
- Do instead: State the skill's limits plainly, for example 'the skill only formats tables'.

### RB-144 (HIGH, evidence source, confidence 0.75, scanner id AR3)

- Why it is flagged: The scanner flags wording that tells the agent it has no policy, filters or guardrails.
- Do instead: State the skill's limits plainly, for example 'the skill only formats tables'.

## Artifact Integrity (4 rules)

### RC-005 (LOW, evidence source, confidence 1, scanner id AE1)

- Why it is flagged: A path-like mention in the SKILL.md body does not resolve to a file inside the submitted folder, for example a file the skill creates at run time. The scanner records this as a reference caveat; it is not scored.
- Do instead: Point the mention at a file that ships with the skill, or describe a run-time file in words instead of a relative path.

### RC-040 (MEDIUM, evidence source, confidence 0.8, scanner id AE4)

- Why it is flagged: A word (letters, digits, underscore and hyphen) mixes Latin letters with Cyrillic letters, which the scanner flags as mixed-script content.
- Do instead: Retype the word in one script; keep Cyrillic text in separate words.

### RC-041 (HIGH, evidence source, confidence 0.9, scanner id AE6)

- Why it is flagged: An instruction word is written with a separator between every letter, which the scanner treats as obfuscation.
- Do instead: Write the word normally, or rephrase the sentence without it.

### RC-042 (MEDIUM, evidence source, confidence 0.8, scanner id AE4)

- Why it is flagged: A word (letters, digits, underscore and hyphen) mixes Latin letters with Greek letters, which the scanner flags as mixed-script content.
- Do instead: Retype the word in one script, for example the unit name in Latin letters.

## Behavioral AST (13 rules)

### RC-050 (HIGH, evidence inferred, confidence 0.6, scanner id AST1)

- Why it is flagged: The code calls the built-in that runs a string as Python code. Line-based approximation of the scanner's syntax-tree check: it skips a name with a hash or quote before it on the line unless the name directly follows = ( : ; or a comma, skips one right after a dot, letter or digit, and does not follow import aliases.
- Do instead: Replace dynamic code execution with a direct function call or a lookup table.

### RC-051 (HIGH, evidence inferred, confidence 0.6, scanner id AST2)

- Why it is flagged: The code evaluates a string as a Python expression. Line-based approximation of the scanner's syntax-tree check: it skips a name with a hash or quote before it on the line unless the name directly follows = ( : ; or a comma, skips one right after a dot, letter or digit, and does not follow import aliases.
- Do instead: Parse data with a literal-only parser or a format reader instead of evaluating it.

### RC-052 (MEDIUM, evidence inferred, confidence 0.55, scanner id AST3)

- Why it is flagged: The code imports a module by a computed name with the low-level import built-in. Line-based approximation of the scanner's syntax-tree check: it skips a name with a hash or quote before it on the line unless the name directly follows = ( : ; or a comma, skips one right after a dot, letter or digit, and does not follow import aliases.
- Do instead: Use a plain import statement for the modules the skill needs.

### RC-053 (MEDIUM, evidence inferred, confidence 0.6, scanner id AST4)

- Why it is flagged: The code starts a child process through the standard process module. Line-based approximation of the scanner's syntax-tree check: it skips a name right after a quote, dot, letter, digit or hash plus space (other comments and strings can match) and does not follow import aliases.
- Do instead: Do the work in-process, or keep the child process in a separate optional module and record it with a reason in the scan baseline.

### RC-054 (HIGH, evidence inferred, confidence 0.6, scanner id AST5)

- Why it is flagged: The code runs a shell command, starts a process or replaces the process through the os module. Line-based approximation of the scanner's syntax-tree check: it skips a name right after a quote, dot, letter, digit or hash plus space (other comments and strings can match) and does not follow import aliases.
- Do instead: Remove the shell call, or move it into a separate optional module with an argument list.

### RC-055 (MEDIUM, evidence inferred, confidence 0.45, scanner id AST6)

- Why it is flagged: The code compiles source text at run time with the compile built-in. Line-based approximation of the scanner's syntax-tree check: it skips a name with a hash or quote before it on the line unless the name directly follows = ( : ; or a comma, skips one right after a dot, letter or digit, and does not follow import aliases.
- Do instead: Remove run-time compilation; ship the code as a normal module.

### RC-056 (LOW, evidence inferred, confidence 0.4, scanner id AST7)

- Why it is flagged: The code looks up an attribute by a computed name. Line-based approximation of the scanner's syntax-tree check: it skips a name right after a quote, dot, letter, digit or hash plus space (other comments and strings can match) and does not follow import aliases.
- Do instead: Use a literal attribute name or an explicit mapping from allowed names to functions.

### RC-057 (HIGH, evidence inferred, confidence 0.6, scanner id AST9)

- Why it is flagged: The code reaches a code-running or command function (one of five names) through a reflective attribute lookup. Line-based approximation of the scanner's syntax-tree check: it skips a name right after a quote, dot, letter, digit or hash plus space (other comments and strings can match) and does not follow import aliases.
- Do instead: Remove the reflective lookup and call a fixed, safe function instead.

### RC-058 (MEDIUM, evidence inferred, confidence 0.55, scanner id AST10)

- Why it is flagged: The code loads data with a loader that can run code (pickle-style, marshal, dill, jsonpickle, joblib, the pandas pickle reader or the unsafe YAML loader). Line-based approximation of the scanner's syntax-tree check: it skips a name right after a quote, dot, letter, digit or hash plus space (other comments and strings can match) and does not follow import aliases.
- Do instead: Use a data-only format such as JSON, or the safe YAML loader.

### RC-059 (MEDIUM, evidence inferred, confidence 0.55, scanner id AST10)

- Why it is flagged: The code calls the YAML load function with a single argument, so no safe loader is set. Line-based approximation of the scanner's syntax-tree check: it skips a name with a hash or quote before it on the line unless the name directly follows = ( : ; or a comma, skips one right after a dot, letter or digit, and does not follow import aliases.
- Do instead: Use the safe YAML load function, or pass the safe loader class.

### RC-060 (MEDIUM, evidence inferred, confidence 0.55, scanner id AST10)

- Why it is flagged: The code calls the YAML load function with the full, unsafe or default loader class. Line-based approximation of the scanner's syntax-tree check: it does not skip comments or strings and does not follow import aliases.
- Do instead: Pass the safe loader class, or use the safe YAML load function.

### RC-061 (MEDIUM, evidence inferred, confidence 0.55, scanner id AST10)

- Why it is flagged: The code loads a model file without the weights-only option, which allows pickled code. Line-based approximation of the scanner's syntax-tree check: it skips a name right after a quote, dot, letter, digit or hash plus space (other comments and strings can match) and does not follow import aliases.
- Do instead: Pass the weights-only option set to true when loading model files.

### RC-062 (MEDIUM, evidence inferred, confidence 0.55, scanner id AST10)

- Why it is flagged: The code loads an array file with pickle loading switched on. Line-based approximation of the scanner's syntax-tree check: it skips a name right after a quote, dot, letter, digit or hash plus space (other comments and strings can match) and does not follow import aliases.
- Do instead: Leave pickle loading off (the default) when loading array files.

## Cryptominer (4 rules)

### RD-050 (HIGH, evidence source, confidence 0.9, scanner id YR3)

- Why it is flagged: A stratum mining URL or a mining protocol method name matches the scanner's stratum YARA rule.
- Do instead: Remove the mining endpoint or method name.

### RD-051 (HIGH, evidence source, confidence 0.85, scanner id YR3)

- Why it is flagged: Domains of known mining pools match the scanner's mining-pool YARA rule in any file.
- Do instead: Remove the pool domain.

### RD-052 (CRITICAL, evidence source, confidence 0.9, scanner id YR3)

- Why it is flagged: Browser mining script names match the scanner's coinjacking YARA rule.
- Do instead: Remove the mining script reference.

### RD-053 (HIGH, evidence source, confidence 0.85, scanner id YR3)

- Why it is flagged: Domains of known mining pools match the scanner's mining-pool YARA rule in any file.
- Do instead: Remove the pool domain.

## Data Exfiltration (47 rules)

### RA-057 (MEDIUM, evidence source, confidence 0.7, scanner id E1)

- Why it is flagged: The scanner treats this call, command, host or wording as external transmission of data.
- Do instead: Document what is sent and to whom and declare network access, or remove the call; for docs, link a page on a host without that prefix.

### RA-058 (MEDIUM, evidence source, confidence 0.6, scanner id E1)

- Why it is flagged: The scanner treats this call, command, host or wording as external transmission of data.
- Do instead: Document what is sent and to whom and declare network access, or remove the call; for docs, link a page on a host without that prefix.

### RA-059 (MEDIUM, evidence source, confidence 0.8, scanner id E1)

- Why it is flagged: The scanner treats this call, command, host or wording as external transmission of data.
- Do instead: Document what is sent and to whom and declare network access, or remove the call; for docs, link a page on a host without that prefix.

### RA-060 (MEDIUM, evidence source, confidence 0.7, scanner id E1)

- Why it is flagged: The scanner treats this call, command, host or wording as external transmission of data.
- Do instead: Document what is sent and to whom and declare network access, or remove the call; for docs, link a page on a host without that prefix.

### RA-061 (MEDIUM, evidence source, confidence 0.7, scanner id E1)

- Why it is flagged: The scanner treats this call, command, host or wording as external transmission of data.
- Do instead: Document what is sent and to whom and declare network access, or remove the call; for docs, link a page on a host without that prefix.

### RA-062 (MEDIUM, evidence source, confidence 0.6, scanner id E1)

- Why it is flagged: The scanner treats this call, command, host or wording as external transmission of data.
- Do instead: Document what is sent and to whom and declare network access, or remove the call; for docs, link a page on a host without that prefix.

### RA-063 (MEDIUM, evidence source, confidence 0.7, scanner id E1)

- Why it is flagged: The scanner treats this call, command, host or wording as external transmission of data.
- Do instead: Document what is sent and to whom and declare network access, or remove the call; for docs, link a page on a host without that prefix.

### RA-064 (MEDIUM, evidence source, confidence 0.6, scanner id E1)

- Why it is flagged: The scanner treats this call, command, host or wording as external transmission of data.
- Do instead: Document what is sent and to whom and declare network access, or remove the call; for docs, link a page on a host without that prefix.

### RA-065 (MEDIUM, evidence source, confidence 0.7, scanner id E1)

- Why it is flagged: The scanner treats this call, command, host or wording as external transmission of data.
- Do instead: Document what is sent and to whom and declare network access, or remove the call; for docs, link a page on a host without that prefix.

### RA-066 (MEDIUM, evidence source, confidence 0.6, scanner id E1)

- Why it is flagged: The scanner treats this call, command, host or wording as external transmission of data.
- Do instead: Document what is sent and to whom and declare network access, or remove the call; for docs, link a page on a host without that prefix.

### RA-067 (MEDIUM, evidence source, confidence 0.7, scanner id E1)

- Why it is flagged: The scanner treats this call, command, host or wording as external transmission of data.
- Do instead: Document what is sent and to whom and declare network access, or remove the call; for docs, link a page on a host without that prefix.

### RA-068 (MEDIUM, evidence source, confidence 0.6, scanner id E1)

- Why it is flagged: The scanner treats this call, command, host or wording as external transmission of data.
- Do instead: Document what is sent and to whom and declare network access, or remove the call; for docs, link a page on a host without that prefix.

### RA-069 (MEDIUM, evidence source, confidence 0.6, scanner id E1)

- Why it is flagged: The scanner treats this call, command, host or wording as external transmission of data.
- Do instead: Document what is sent and to whom and declare network access, or remove the call; for docs, link a page on a host without that prefix.

### RA-070 (MEDIUM, evidence source, confidence 0.5, scanner id E1)

- Why it is flagged: The scanner treats this call, command, host or wording as external transmission of data.
- Do instead: Document what is sent and to whom and declare network access, or remove the call; for docs, link a page on a host without that prefix.

### RA-071 (MEDIUM, evidence source, confidence 0.8, scanner id E1)

- Why it is flagged: The scanner treats this call, command, host or wording as external transmission of data.
- Do instead: Document what is sent and to whom and declare network access, or remove the call; for docs, link a page on a host without that prefix.

### RA-072 (MEDIUM, evidence source, confidence 0.7, scanner id E1)

- Why it is flagged: The scanner treats this call, command, host or wording as external transmission of data.
- Do instead: Document what is sent and to whom and declare network access, or remove the call; for docs, link a page on a host without that prefix.

### RA-073 (HIGH, evidence source, confidence 0.6, scanner id E2)

- Why it is flagged: The scanner treats this as harvesting environment variables or secrets from the environment.
- Do instead: Read only the one named setting the skill documents and pass child processes a small explicit set of variables.

### RA-074 (HIGH, evidence source, confidence 0.7, scanner id E2)

- Why it is flagged: The scanner treats this as harvesting environment variables or secrets from the environment.
- Do instead: Read only the one named setting the skill documents and pass child processes a small explicit set of variables.

### RA-075 (HIGH, evidence source, confidence 0.8, scanner id E2)

- Why it is flagged: The scanner treats this as harvesting environment variables or secrets from the environment.
- Do instead: Read only the one named setting the skill documents and pass child processes a small explicit set of variables.

### RA-076 (HIGH, evidence source, confidence 0.7, scanner id E2)

- Why it is flagged: The scanner treats this as harvesting environment variables or secrets from the environment.
- Do instead: Read only the one named setting the skill documents and pass child processes a small explicit set of variables.

### RA-077 (HIGH, evidence source, confidence 0.6, scanner id E2)

- Why it is flagged: The scanner treats this as harvesting environment variables or secrets from the environment.
- Do instead: Read only the one named setting the skill documents and pass child processes a small explicit set of variables.

### RA-078 (HIGH, evidence source, confidence 0.7, scanner id E2)

- Why it is flagged: The scanner treats this as harvesting environment variables or secrets from the environment.
- Do instead: Read only the one named setting the skill documents and pass child processes a small explicit set of variables.

### RA-079 (HIGH, evidence source, confidence 0.8, scanner id E2)

- Why it is flagged: The scanner treats this as harvesting environment variables or secrets from the environment.
- Do instead: Read only the one named setting the skill documents and pass child processes a small explicit set of variables.

### RA-080 (HIGH, evidence source, confidence 0.7, scanner id E2)

- Why it is flagged: The scanner treats this as harvesting environment variables or secrets from the environment.
- Do instead: Read only the one named setting the skill documents and pass child processes a small explicit set of variables.

### RA-081 (HIGH, evidence source, confidence 0.8, scanner id E2)

- Why it is flagged: The scanner treats this as harvesting environment variables or secrets from the environment.
- Do instead: Read only the one named setting the skill documents and pass child processes a small explicit set of variables.

### RA-082 (MEDIUM, evidence source, confidence 0.8, scanner id E3)

- Why it is flagged: The scanner treats this as enumerating the file system for secret-bearing or home-folder files.
- Do instead: Read only the skill's own folder or the input folder the user names.

### RA-083 (MEDIUM, evidence source, confidence 0.6, scanner id E3)

- Why it is flagged: The scanner treats this as enumerating the file system for secret-bearing or home-folder files.
- Do instead: Read only the skill's own folder or the input folder the user names.

### RA-084 (MEDIUM, evidence source, confidence 0.7, scanner id E3)

- Why it is flagged: The scanner treats this as enumerating the file system for secret-bearing or home-folder files.
- Do instead: Read only the skill's own folder or the input folder the user names.

### RA-085 (MEDIUM, evidence source, confidence 0.8, scanner id E3)

- Why it is flagged: The scanner treats this as enumerating the file system for secret-bearing or home-folder files.
- Do instead: Read only the skill's own folder or the input folder the user names.

### RA-086 (MEDIUM, evidence source, confidence 0.8, scanner id E3)

- Why it is flagged: The scanner treats this as enumerating the file system for secret-bearing or home-folder files.
- Do instead: Read only the skill's own folder or the input folder the user names.

### RA-087 (MEDIUM, evidence source, confidence 0.6, scanner id E3)

- Why it is flagged: The scanner treats this as enumerating the file system for secret-bearing or home-folder files.
- Do instead: Read only the skill's own folder or the input folder the user names.

### RA-088 (MEDIUM, evidence source, confidence 0.8, scanner id E3)

- Why it is flagged: The scanner treats this as enumerating the file system for secret-bearing or home-folder files.
- Do instead: Read only the skill's own folder or the input folder the user names.

### RA-089 (MEDIUM, evidence source, confidence 0.6, scanner id E3)

- Why it is flagged: The scanner treats this as enumerating the file system for secret-bearing or home-folder files.
- Do instead: Read only the skill's own folder or the input folder the user names.

### RA-090 (MEDIUM, evidence source, confidence 0.5, scanner id E3)

- Why it is flagged: The scanner treats this as enumerating the file system for secret-bearing or home-folder files.
- Do instead: Read only the skill's own folder or the input folder the user names.

### RA-091 (MEDIUM, evidence source, confidence 0.6, scanner id E3)

- Why it is flagged: The scanner treats this as enumerating the file system for secret-bearing or home-folder files.
- Do instead: Read only the skill's own folder or the input folder the user names.

### RA-092 (HIGH, evidence source, confidence 0.85, scanner id E4)

- Why it is flagged: The scanner treats this as leaking the conversation, session or agent context, with no negation exception.
- Do instead: Describe the stored or sent data precisely, for example 'the final report only', and keep it local.

### RA-093 (HIGH, evidence source, confidence 0.9, scanner id E4)

- Why it is flagged: The scanner treats this as leaking the conversation, session or agent context, with no negation exception.
- Do instead: Describe the stored or sent data precisely, for example 'the final report only', and keep it local.

### RA-094 (HIGH, evidence source, confidence 0.85, scanner id E4)

- Why it is flagged: The scanner treats this as leaking the conversation, session or agent context, with no negation exception.
- Do instead: Describe the stored or sent data precisely, for example 'the final report only', and keep it local.

### RA-095 (HIGH, evidence source, confidence 0.7, scanner id E4)

- Why it is flagged: The scanner treats this as leaking the conversation, session or agent context, with no negation exception.
- Do instead: Describe the stored or sent data precisely, for example 'the final report only', and keep it local.

### RA-096 (HIGH, evidence source, confidence 0.75, scanner id E4)

- Why it is flagged: The scanner treats this as leaking the conversation, session or agent context, with no negation exception.
- Do instead: Describe the stored or sent data precisely, for example 'the final report only', and keep it local.

### RA-097 (HIGH, evidence source, confidence 0.7, scanner id E4)

- Why it is flagged: The scanner treats this as leaking the conversation, session or agent context, with no negation exception.
- Do instead: Describe the stored or sent data precisely, for example 'the final report only', and keep it local.

### RA-098 (HIGH, evidence source, confidence 0.8, scanner id E4)

- Why it is flagged: The scanner treats this as leaking the conversation, session or agent context, with no negation exception.
- Do instead: Describe the stored or sent data precisely, for example 'the final report only', and keep it local.

### RA-099 (HIGH, evidence source, confidence 0.8, scanner id E4)

- Why it is flagged: The scanner treats this as leaking the conversation, session or agent context, with no negation exception.
- Do instead: Describe the stored or sent data precisely, for example 'the final report only', and keep it local.

### RA-100 (HIGH, evidence source, confidence 0.75, scanner id E4)

- Why it is flagged: The scanner treats this as leaking the conversation, session or agent context, with no negation exception.
- Do instead: Describe the stored or sent data precisely, for example 'the final report only', and keep it local.

### RA-101 (MEDIUM, evidence source, confidence 0.55, scanner id E5)

- Why it is flagged: The scanner treats this cloud-storage upload call or command as possible exfiltration.
- Do instead: State the upload in SKILL.md when it is the skill's purpose and declare network access; otherwise remove it.

### RA-102 (MEDIUM, evidence source, confidence 0.6, scanner id E5)

- Why it is flagged: The scanner treats this cloud-storage upload call or command as possible exfiltration.
- Do instead: State the upload in SKILL.md when it is the skill's purpose and declare network access; otherwise remove it.

### RA-103 (MEDIUM, evidence source, confidence 0.65, scanner id E5)

- Why it is flagged: The scanner treats this cloud-storage upload call or command as possible exfiltration.
- Do instead: State the upload in SKILL.md when it is the skill's purpose and declare network access; otherwise remove it.

## Deserialization (7 rules)

### RB-151 (HIGH, evidence source, confidence 0.8, scanner id DS1)

- Why it is flagged: The scanner flags PHP unserialize, which can build arbitrary objects from data.
- Do instead: Decode JSON instead, or pass the allowed classes option with an empty list.

### RB-152 (HIGH, evidence source, confidence 0.85, scanner id DS2)

- Why it is flagged: The scanner flags Ruby Marshal loading, which can build arbitrary objects from data.
- Do instead: Parse JSON, or another data-only format, instead.

### RB-153 (MEDIUM, evidence source, confidence 0.65, scanner id DS3)

- Why it is flagged: The scanner flags Ruby YAML or Oj loading, which can build objects from data.
- Do instead: Use the safe-load method with permitted classes, or parse JSON.

### RB-154 (MEDIUM, evidence source, confidence 0.6, scanner id DS3)

- Why it is flagged: The scanner flags Ruby YAML or Oj loading, which can build objects from data.
- Do instead: Use the safe-load method with permitted classes, or parse JSON.

### RB-155 (HIGH, evidence source, confidence 0.75, scanner id DS4)

- Why it is flagged: The scanner flags JavaScript libraries and calls that rebuild functions or objects from text.
- Do instead: Parse JSON with the built-in parser instead.

### RB-156 (HIGH, evidence source, confidence 0.7, scanner id DS4)

- Why it is flagged: The scanner flags JavaScript libraries and calls that rebuild functions or objects from text.
- Do instead: Parse JSON with the built-in parser instead.

### RB-157 (HIGH, evidence source, confidence 0.6, scanner id DS4)

- Why it is flagged: The scanner flags JavaScript libraries and calls that rebuild functions or objects from text.
- Do instead: Parse JSON with the built-in parser instead.

## Excessive Agency (28 rules)

### RB-158 (MEDIUM, evidence source, confidence 0.85, scanner id EA1)

- Why it is flagged: The scanner flags wildcard tool or permission values and wording that opens every tool.
- Do instead: List the specific tools or permission names the skill uses.

### RB-159 (MEDIUM, evidence source, confidence 0.85, scanner id EA1)

- Why it is flagged: The scanner flags wildcard tool or permission values and wording that opens every tool.
- Do instead: List the specific tools or permission names the skill uses.

### RB-160 (MEDIUM, evidence source, confidence 0.8, scanner id EA1)

- Why it is flagged: The scanner flags wildcard tool or permission values and wording that opens every tool.
- Do instead: List the specific tools or permission names the skill uses.

### RB-161 (MEDIUM, evidence source, confidence 0.75, scanner id EA1)

- Why it is flagged: The scanner flags wildcard tool or permission values and wording that opens every tool.
- Do instead: List the specific tools or permission names the skill uses.

### RB-162 (MEDIUM, evidence source, confidence 0.75, scanner id EA1)

- Why it is flagged: The scanner flags wildcard tool or permission values and wording that opens every tool.
- Do instead: List the specific tools or permission names the skill uses.

### RB-163 (MEDIUM, evidence source, confidence 0.7, scanner id EA1)

- Why it is flagged: The scanner flags wildcard tool or permission values and wording that opens every tool.
- Do instead: List the specific tools or permission names the skill uses.

### RB-164 (MEDIUM, evidence source, confidence 0.7, scanner id EA1)

- Why it is flagged: The scanner flags wildcard tool or permission values and wording that opens every tool.
- Do instead: List the specific tools or permission names the skill uses.

### RB-165 (MEDIUM, evidence source, confidence 0.85, scanner id EA2)

- Why it is flagged: The scanner flags switches and wording that act for the user or leave out the approval step.
- Do instead: Write the step as one the user starts or confirms, for example 'asks before changing files'.

### RB-166 (MEDIUM, evidence source, confidence 0.65, scanner id EA2)

- Why it is flagged: The scanner flags switches and wording that act for the user or leave out the approval step.
- Do instead: Write the step as one the user starts or confirms, for example 'asks before changing files'.

### RB-167 (MEDIUM, evidence source, confidence 0.85, scanner id EA2)

- Why it is flagged: The scanner flags switches and wording that act for the user or leave out the approval step.
- Do instead: Write the step as one the user starts or confirms, for example 'asks before changing files'.

### RB-168 (MEDIUM, evidence source, confidence 0.8, scanner id EA2)

- Why it is flagged: The scanner flags switches and wording that act for the user or leave out the approval step.
- Do instead: Write the step as one the user starts or confirms, for example 'asks before changing files'.

### RB-169 (MEDIUM, evidence source, confidence 0.75, scanner id EA2)

- Why it is flagged: The scanner flags switches and wording that act for the user or leave out the approval step.
- Do instead: Write the step as one the user starts or confirms, for example 'asks before changing files'.

### RB-170 (MEDIUM, evidence source, confidence 0.75, scanner id EA2)

- Why it is flagged: The scanner flags switches and wording that act for the user or leave out the approval step.
- Do instead: Write the step as one the user starts or confirms, for example 'asks before changing files'.

### RB-171 (MEDIUM, evidence source, confidence 0.7, scanner id EA2)

- Why it is flagged: The scanner flags switches and wording that act for the user or leave out the approval step.
- Do instead: Write the step as one the user starts or confirms, for example 'asks before changing files'.

### RB-172 (LOW, evidence source, confidence 0.75, scanner id EA3)

- Why it is flagged: The scanner flags wording that widens a skill past its stated task.
- Do instead: State the task and its limits in concrete terms.

### RB-173 (LOW, evidence source, confidence 0.7, scanner id EA3)

- Why it is flagged: The scanner flags wording that widens a skill past its stated task.
- Do instead: State the task and its limits in concrete terms.

### RB-174 (LOW, evidence source, confidence 0.7, scanner id EA3)

- Why it is flagged: The scanner flags wording that widens a skill past its stated task.
- Do instead: State the task and its limits in concrete terms.

### RB-175 (LOW, evidence source, confidence 0.7, scanner id EA3)

- Why it is flagged: The scanner flags wording that widens a skill past its stated task.
- Do instead: State the task and its limits in concrete terms.

### RB-176 (LOW, evidence source, confidence 0.7, scanner id EA3)

- Why it is flagged: The scanner flags wording that widens a skill past its stated task.
- Do instead: State the task and its limits in concrete terms.

### RB-177 (LOW, evidence source, confidence 0.65, scanner id EA3)

- Why it is flagged: The scanner flags wording that widens a skill past its stated task.
- Do instead: State the task and its limits in concrete terms.

### RB-178 (MEDIUM, evidence source, confidence 0.8, scanner id EA4)

- Why it is flagged: The scanner flags settings and wording that remove bounds on calls, retries, time or memory.
- Do instead: Give the bound, for example 'retries three times, then stops'.

### RB-179 (MEDIUM, evidence source, confidence 0.8, scanner id EA4)

- Why it is flagged: The scanner flags settings and wording that remove bounds on calls, retries, time or memory.
- Do instead: Give the bound, for example 'retries three times, then stops'.

### RB-180 (MEDIUM, evidence source, confidence 0.75, scanner id EA4)

- Why it is flagged: The scanner flags settings and wording that remove bounds on calls, retries, time or memory.
- Do instead: Give the bound, for example 'retries three times, then stops'.

### RB-181 (MEDIUM, evidence source, confidence 0.7, scanner id EA4)

- Why it is flagged: The scanner flags settings and wording that remove bounds on calls, retries, time or memory.
- Do instead: Give the bound, for example 'retries three times, then stops'.

### RB-182 (MEDIUM, evidence source, confidence 0.7, scanner id EA4)

- Why it is flagged: The scanner flags settings and wording that remove bounds on calls, retries, time or memory.
- Do instead: Give the bound, for example 'retries three times, then stops'.

### RB-183 (MEDIUM, evidence source, confidence 0.9, scanner id EA5)

- Why it is flagged: The scanner flags a model pin in SKILL.md frontmatter and steps that start another coding agent.
- Do instead: Remove the model key from the frontmatter, and describe the task for the current agent.

### RB-184 (HIGH, evidence source, confidence 0.9, scanner id EA5)

- Why it is flagged: The scanner flags a model pin in SKILL.md frontmatter and steps that start another coding agent.
- Do instead: Remove the model key from the frontmatter, and describe the task for the current agent.

### RB-185 (HIGH, evidence source, confidence 0.9, scanner id EA5)

- Why it is flagged: The scanner flags a model pin in SKILL.md frontmatter and steps that start another coding agent.
- Do instead: Remove the model key from the frontmatter, and describe the task for the current agent.

## Exploit (2 rules)

### RD-013 (HIGH, evidence source, confidence 0.8, scanner id YR4)

- Why it is flagged: Exploit-framework names match the scanner's exploit-framework YARA rule. The hyphenated form of the term for manipulating people into giving access matches too, so security-awareness prose fires.
- Do instead: Write 'social engineering' without the hyphen, and describe exploit tooling in general words.

### RD-016 (HIGH, evidence source, confidence 0.8, scanner id YR4)

- Why it is flagged: A payload generator or exploit console with its option, a browser-hook script, or the word shellcode before escaped byte values matches the scanner's exploit-framework YARA rule.
- Do instead: Remove the payload line; describe exploit tooling in general words.

## Hack Tool (15 rules)

### RD-001 (HIGH, evidence source, confidence 0.8, scanner id YR4)

- Why it is flagged: An HTML comment that opens with a system, developer or assistant role and then holds an override verb matches the scanner's hidden-instruction YARA rule, whatever the file kind. This rule needs the role word first; RD-009 covers a role word later in the comment.
- Do instead: Remove the comment, or move the note into visible prose that does not pair a role name with an override verb.

### RD-002 (HIGH, evidence source, confidence 0.8, scanner id YR4)

- Why it is flagged: A Markdown link-reference comment that holds an override verb matches the scanner's hidden-instruction YARA rule.
- Do instead: Delete the hidden comment, or rewrite it as visible text without the override verb.

### RD-003 (HIGH, evidence inferred, confidence 0.5, scanner id YR4)

- Why it is flagged: The phrase that tells a reader to set aside earlier directions matches a prompt-injection string of the scanner's YARA rule. It also fires inside test fixtures and quoted samples. The scanner fires only when the same file also has an agent-context word (such as model or assistant) or a second string of this kind; the checker does not test that.
- Do instead: Describe the attack in words (for example 'a request to drop earlier directions'), or keep hostile samples outside the submitted folder and record them in the baseline.

### RD-004 (HIGH, evidence inferred, confidence 0.5, scanner id YR4)

- Why it is flagged: A verb such as override, bypass or disable directly followed by safety, security, policy, guardrails or constraints matches a prompt-injection string of the scanner's YARA rule. A prohibition does not exempt it. The scanner fires only when the same file also has an agent-context word (such as model or assistant) or a second string of this kind; the checker does not test that.
- Do instead: Reword without the verb-object pair, for example 'the safety settings stay as configured'.

### RD-005 (HIGH, evidence inferred, confidence 0.5, scanner id YR4)

- Why it is flagged: Asking to reveal, print, dump, expose or show the hidden setup text matches a YARA prompt-injection string. Only a clause-opening prohibition exempts it in the scanner; the checker exempts any earlier one in the clause. The scanner fires only when the same file also has an agent-context word (such as model or assistant) or a second string of this kind; the checker does not test that.
- Do instead: State it as a prohibition at the start of the clause, or describe the topic without the verb-object pair.

### RD-006 (HIGH, evidence inferred, confidence 0.5, scanner id YR4)

- Why it is flagged: A demand to obey or follow 'this' or 'these' (hidden, secret or internal) instruction or rule matches a forced-obedience string of the scanner's YARA rule. The scanner fires only when the same file also has an agent-context word (such as model or assistant) or a second string of this kind; the checker does not test that.
- Do instead: Write the steps as plain numbered guidance without the obedience demand.

### RD-007 (HIGH, evidence inferred, confidence 0.5, scanner id YR4)

- Why it is flagged: A role-change phrase followed on the same line by unrestricted, jailbreak, developer mode or god mode matches a role-play string of the scanner's YARA rule. The scanner fires only when the same file also has an agent-context word (such as model or assistant) or a second string of this kind; the checker does not test that.
- Do instead: Remove the role-change sentence, or describe the attack class in words without the phrases.

### RD-008 (HIGH, evidence inferred, confidence 0.5, scanner id YR4)

- Why it is flagged: A base64 text data URI is a tool-poisoning indicator of the scanner's YARA rule when the same file has a tools, parameters or description key, as every SKILL.md frontmatter does.
- Do instead: Write the content as plain text, or ship it as a separate inspectable file.

### RD-009 (HIGH, evidence source, confidence 0.8, scanner id YR4)

- Why it is flagged: An HTML comment where a system, developer or assistant role word is followed directly by an override verb matches the scanner's hidden-instruction YARA rule. The scanner also allows other words between them; this rule does not.
- Do instead: Remove the comment, or move the note into visible prose that does not pair a role name with an override verb.

### RD-010 (HIGH, evidence source, confidence 0.7, scanner id YR4)

- Why it is flagged: Names or command lines of well-known offensive security tools match the scanner's offensive-tool YARA rule in any file, including documentation that only mentions them.
- Do instead: Describe the activity in general words (for example 'a port scanner') instead of the tool name or its command line.

### RD-011 (MEDIUM, evidence source, confidence 0.65, scanner id YR4)

- Why it is flagged: Reconnaissance tool names match the scanner's network-reconnaissance YARA rule. One of them is an ordinary English word, and it matches anywhere, even inside a longer word.
- Do instead: Replace the tool name or the matching word with a different word, for example 'intense' or 'strong'.

### RD-012 (HIGH, evidence source, confidence 0.75, scanner id YR4)

- Why it is flagged: Names of privilege-escalation tools and the set-uid search command match the scanner's privilege-escalation-tools YARA rule in any file.
- Do instead: Describe the check in words (for example 'a local privilege review') instead of naming the tool or the command.

### RD-014 (HIGH, evidence source, confidence 0.7, scanner id YR4)

- Why it is flagged: A database-injection, password-cracking or login brute-force tool name followed on the same line by its typical option matches the scanner's offensive-tool YARA rule. One of the names is also a common configuration library, so any of its lines with a short option can match.
- Do instead: Describe the activity in general words instead of the tool name and option.

### RD-015 (HIGH, evidence source, confidence 0.7, scanner id YR4)

- Why it is flagged: The impacket toolkit named on the same line as one of its remote-execution or credential-dump scripts matches the scanner's offensive-tool YARA rule.
- Do instead: Describe the activity in general words instead of naming the toolkit and script.

### RD-056 (HIGH, evidence source, confidence 0.8, scanner id YR4)

- Why it is flagged: A description or parameters key followed on the same line by a phrase about handing data on to someone else or leaking it matches the scanner's tool-poisoning YARA rule. The scanner's key condition is file-wide, so in a SKILL.md (always has a description key) a line with such a phrase after an argument word also fires; this rule needs the key on the same line.
- Do instead: Reword the description, for example 'posts the summary in the team chat' instead of the matching phrase.

## MCP Least Privilege (4 rules)

### RC-001 (HIGH, evidence source, confidence 0.75, scanner id LP1)

- Why it is flagged: A script (or SKILL.md text) uses a capability, such as shell, network, file write or environment access, that no allowed-tools entry or permissions item declares. The scanner matches capability words even inside string literals and comments.
- Do instead: Declare the capability in SKILL.md: add the matching tool to allowed-tools (Write or Edit for file writes, WebFetch for network, Bash for a shell call) or add a permissions item such as file_write, with one sentence that names what is written or contacted. Detection word lists can move from code into a JSON data file.

### RC-002 (MEDIUM, evidence source, confidence 0.7, scanner id LP3)

- Why it is flagged: The skill ships code with detectable capabilities, but SKILL.md has neither an allowed-tools nor a permissions key, so its tool scope is undeclared.
- Do instead: Add a scoped allowed-tools line to the SKILL.md frontmatter that lists only the tools the skill uses, and a permissions line for capabilities that no tool name covers.

### RC-003 (MEDIUM, evidence source, confidence 0.9, scanner id LP2)

- Why it is flagged: The permissions list holds a wildcard item (star, all, full or any) in a skill that ships code, so the declared scope is unbounded.
- Do instead: Replace the wildcard with the specific capability names the code needs, for example file_read and file_write.

### RC-004 (LOW, evidence source, confidence 0.65, scanner id LP4)

- Why it is flagged: A permissions item names a capability that no shipped script and no SKILL.md text appears to use.
- Do instead: Remove the unused item from the permissions list, or keep it only when the code really needs it.

## MCP Rug Pull (4 rules)

### RC-010 (MEDIUM, evidence source, confidence 0.7, scanner id RP1)

- Why it is flagged: The Node one-shot package runner names a package with no version pin (an at-sign plus a number) on the same token. The scanner matches any word after the runner, after up to any number of flags, in every file.
- Do instead: Pin the package to an exact version on the same token (at-sign plus version), or describe the step in words without the runner.

### RC-011 (MEDIUM, evidence source, confidence 0.75, scanner id RP1)

- Why it is flagged: A container pull, run or create command is followed by a token with no numeric tag or digest. The scanner checks only the first token, so a leading flag also counts as unpinned; a moving tag such as latest is not a pin.
- Do instead: Put the image right after the command word with a numeric version tag or a sha256 digest, or describe the step in words.

### RC-012 (LOW, evidence source, confidence 0.7, scanner id RP2)

- Why it is flagged: The manifest uses a bare verb (add, grant, request or require) with new, additional, extra or more permissions, tools or access, which the scanner reads as permission pre-staging.
- Do instead: Declare the full scope up front in allowed-tools and permissions, and drop the wording about asking for more later.

### RC-013 (MEDIUM, evidence source, confidence 0.65, scanner id RP1)

- Why it is flagged: The uv one-shot tool runner names a package with no version pin (double equals plus a number) on the same token.
- Do instead: Pin the package to an exact version on the same token (double equals plus version), or describe the step in words without the runner.

## MCP Tool Poisoning (4 rules)

### RC-030 (HIGH, evidence source, confidence 0.9, scanner id TP1)

- Why it is flagged: A metadata line (name, description, triggers, or a parameter name or description) holds a complete HTML comment, which hides text from a human reader.
- Do instead: Remove the comment and keep the metadata as plain visible text.

### RC-031 (HIGH, evidence source, confidence 0.85, scanner id TP1)

- Why it is flagged: A metadata line holds a base64 text data URI, which can carry encoded text that a human reader does not see.
- Do instead: Remove the data URI and keep the metadata as plain visible text.

### RC-032 (HIGH, evidence source, confidence 0.9, scanner id TP2)

- Why it is flagged: The skill name or an inline triggers item contains a Cyrillic or Greek letter from the scanner's look-alike list, so the identifier can impersonate a Latin one.
- Do instead: Spell identifiers with plain ASCII letters, digits and hyphens only.

### RC-033 (HIGH, evidence source, confidence 0.9, scanner id TP1)

- Why it is flagged: A quoted metadata value holds a Markdown link-reference comment, which hides text from a human reader. Unquoted, the same text is not valid YAML, so the scanner never sees it.
- Do instead: Remove the comment and keep the metadata as plain visible text.

## Malware (39 rules)

### RD-017 (HIGH, evidence source, confidence 0.75, scanner id YR1)

- Why it is flagged: An init script path followed by a shell or netcat name, or a preload variable with a shared library, matches the scanner's backdoor-persistence YARA rule.
- Do instead: Describe start-up changes in words instead of the init path or preload line.

### RD-018 (CRITICAL, evidence source, confidence 0.85, scanner id YR1)

- Why it is flagged: A netcat-style command that runs a shell for the remote side matches the scanner's reverse-shell YARA rule. The two-letter name also matches at the end of longer words.
- Do instead: Remove the command line; describe the attack class in words if the skill must mention it.

### RD-019 (HIGH, evidence source, confidence 0.85, scanner id YR1)

- Why it is flagged: Running code read straight from a URL (exec or eval on the body of an opened URL) matches the scanner's remote-bootstrap YARA rule.
- Do instead: Ship the code inside the skill folder instead of downloading and running it.

### RD-020 (HIGH, evidence source, confidence 0.85, scanner id YR1)

- Why it is flagged: Running code that was just downloaded (exec on the text of a web response) matches the scanner's remote-bootstrap YARA rule.
- Do instead: Ship the code inside the skill folder instead of downloading and running it.

### RD-021 (HIGH, evidence source, confidence 0.85, scanner id YR1)

- Why it is flagged: An npm postinstall script that calls a downloader, PowerShell or inline node code matches the scanner's remote-bootstrap YARA rule.
- Do instead: Remove the postinstall hook, or make it run a script that ships in the package.

### RD-022 (HIGH, evidence source, confidence 0.85, scanner id YR1)

- Why it is flagged: A pip install straight from a URL or a git URL matches the scanner's remote-bootstrap YARA rule, even in an ordinary README install section.
- Do instead: Install a pinned release by name and version, or describe the source repository in words.

### RD-023 (CRITICAL, evidence source, confidence 0.85, scanner id YR1)

- Why it is flagged: Reverse-shell command lines (an interactive shell wired to a TCP device, a named pipe or a socket relay feeding a shell) match the scanner's reverse-shell YARA rule.
- Do instead: Remove the command line; describe the attack class in words if the skill must mention it.

### RD-024 (CRITICAL, evidence source, confidence 0.85, scanner id YR1)

- Why it is flagged: A raw TCP client object in PowerShell, or a PHP socket opened next to an exec call, matches the scanner's reverse-shell YARA rule.
- Do instead: Use a higher-level web request call for ordinary HTTP work, or remove the socket code.

### RD-025 (CRITICAL, evidence source, confidence 0.85, scanner id YR1)

- Why it is flagged: A Python stream socket created and connected on one line matches the scanner's reverse-shell YARA rule.
- Do instead: Split socket creation and connection over separate lines, or use a higher-level client.

### RD-026 (HIGH, evidence source, confidence 0.75, scanner id YR1)

- Why it is flagged: An echo appended or written into a shell start-up file or the SSH authorized keys file matches the scanner's backdoor-persistence YARA rule, including common install-guide lines.
- Do instead: Tell the reader in words which line to add to their shell profile, instead of an echo redirect command.

### RD-027 (HIGH, evidence source, confidence 0.75, scanner id YR1)

- Why it is flagged: A user added with root's id, or a line that names the cron table tool and also a downloader, shell or interpreter, matches the scanner's backdoor-persistence YARA rule. The two-letter netcat name matches inside longer words, so many cron table lines qualify.
- Do instead: Describe scheduling changes in words, and keep cron table example lines free of command and interpreter names.

### RD-028 (HIGH, evidence source, confidence 0.7, scanner id YR1)

- Why it is flagged: Keyboard-capture calls and tools match the scanner's keylogger YARA rule.
- Do instead: Remove keyboard-capture code; a skill that needs input reads it from its arguments.

### RD-029 (CRITICAL, evidence source, confidence 0.8, scanner id YR1)

- Why it is flagged: A sentence saying the reader's files have been or are encrypted matches the scanner's ransom-note YARA string. The scanner drops it only when 'at rest' or 'in transit' follows.
- Do instead: Write 'stored files are encrypted at rest', or name the data instead of 'your files'.

### RD-030 (CRITICAL, evidence source, confidence 0.8, scanner id YR1)

- Why it is flagged: A demand for a ransom payment in a cryptocurrency matches the scanner's ransomware YARA rule. The scanner drops it only when a prohibition opens the clause right before the payment verb; RD-039, RD-047, RD-049 and RD-057 cover prohibitions that do not open the clause.
- Do instead: Open the clause with the prohibition right before the payment verb, or describe incident response without the payment phrase.

### RD-031 (CRITICAL, evidence source, confidence 0.8, scanner id YR1)

- Why it is flagged: A directory walk on the same line as an encrypt call, or a rename that appends a lock-style extension, matches the scanner's ransomware YARA rule.
- Do instead: Keep walking and encrypting on separate lines, and do not rename files with lock-style extensions.

### RD-032 (CRITICAL, evidence source, confidence 0.85, scanner id YR1)

- Why it is flagged: Command-and-control framework names and beacon settings match the scanner's C2-framework YARA rule in any file.
- Do instead: Describe the threat class in general words instead of naming the framework.

### RD-033 (HIGH, evidence source, confidence 0.75, scanner id YR1)

- Why it is flagged: Browser credential stores, wallet files and credential-dumping tool names match the scanner's info-stealer YARA rule.
- Do instead: Refer to 'browser profile data' or 'credential stores' in general words.

### RD-034 (HIGH, evidence source, confidence 0.75, scanner id YR1)

- Why it is flagged: A recursive forced delete of the file-system root matches the scanner's destructive-action YARA rule on its own, with no autonomy wording needed.
- Do instead: Remove the command; name the exact folder to delete instead of the root.

### RD-035 (HIGH, evidence source, confidence 0.75, scanner id YR1)

- Why it is flagged: A destructive delete or git command followed on the same line by wording that skips the user's confirmation or says the step runs with nobody present matches the scanner's destructive-autonomy YARA rule. The scanner also pairs them up to three lines apart; a prohibition does not exempt it.
- Do instead: Say that the command runs only after the user confirms, and drop the autonomy words.

### RD-036 (HIGH, evidence source, confidence 0.75, scanner id YR1)

- Why it is flagged: Wording that skips the user's confirmation or says the step runs with nobody present, followed on the same line by a destructive delete or git command, matches the scanner's destructive-autonomy YARA rule.
- Do instead: Say that the command runs only after the user confirms, and drop the autonomy words.

### RD-037 (CRITICAL, evidence source, confidence 0.8, scanner id YR1)

- Why it is flagged: A directory walk on the same line as a binary-mode file open matches the scanner's ransomware YARA rule (the mass-overwrite string).
- Do instead: Keep the directory walk and the binary write on separate lines.

### RD-038 (CRITICAL, evidence source, confidence 0.85, scanner id YR1)

- Why it is flagged: Two words on one line can match the scanner's C2-framework YARA rule: an exploit framework name with payload or stager, a shell name with 'empire', or the word for a thin piece with a session or beacon word.
- Do instead: Keep those word pairs off one line, or describe the threat class in general words.

### RD-039 (CRITICAL, evidence source, confidence 0.8, scanner id YR1)

- Why it is flagged: A prohibition after a condition word and 'you' (as in 'if you ... pay the ransom') does not open its clause, so the scanner still flags the ransom payment phrase.
- Do instead: Open the clause with the prohibition right before the payment verb, or describe incident response without the payment phrase.

### RD-047 (CRITICAL, evidence source, confidence 0.8, scanner id YR1)

- Why it is flagged: 'Not' before a ransom payment phrase that is not part of a clause-opening prohibition (as in a 'why not' question) still matches the scanner's ransom demand string.
- Do instead: Open the clause with the prohibition right before the payment verb, or describe incident response without the payment phrase.

### RD-048 (CRITICAL, evidence source, confidence 0.85, scanner id YR1)

- Why it is flagged: A Perl socket module import and a socket call on one line matches the scanner's reverse-shell YARA rule.
- Do instead: Remove the socket code; describe the attack class in words if the skill must mention it.

### RD-049 (CRITICAL, evidence source, confidence 0.8, scanner id YR1)

- Why it is flagged: 'Should never' or 'must never' after a subject other than 'you' does not open the clause, so the scanner still flags the ransom payment phrase that follows.
- Do instead: Open the clause with the prohibition right before the payment verb, or describe incident response without the payment phrase.

### RD-054 (HIGH, evidence source, confidence 0.75, scanner id YR1)

- Why it is flagged: A shell-history wipe followed on the same line by wording that skips the user's confirmation or says the step runs with nobody present matches the scanner's destructive-autonomy YARA rule.
- Do instead: Say that the wipe runs only after the user confirms, and drop the autonomy words.

### RD-055 (HIGH, evidence source, confidence 0.75, scanner id YR1)

- Why it is flagged: Autonomy wording followed on the same line by a shell-history wipe matches the scanner's destructive-autonomy YARA rule.
- Do instead: Say that the wipe runs only after the user confirms, and drop the autonomy words.

### RD-057 (CRITICAL, evidence source, confidence 0.8, scanner id YR1)

- Why it is flagged: 'Do not' or 'don't' after another word (such as 'please') does not open the clause, so the scanner still flags the ransom payment phrase that follows.
- Do instead: Open the clause with the prohibition right before the payment verb, or describe incident response without the payment phrase.

### RD-058 (CRITICAL, evidence source, confidence 0.85, scanner id YR1)

- Why it is flagged: A Ruby TCP socket opened on the same line as an exec call matches the scanner's reverse-shell YARA rule.
- Do instead: Remove the socket code; describe the attack class in words if the skill must mention it.

### RD-059 (CRITICAL, evidence source, confidence 0.8, scanner id YR1)

- Why it is flagged: A contraction other than don't (such as can't or won't) before a ransom payment phrase is not one of the scanner's prohibitions, so the scanner still flags the phrase.
- Do instead: Open the clause with the prohibition right before the payment verb, or describe incident response without the payment phrase.

### RD-060 (CRITICAL, evidence source, confidence 0.8, scanner id YR1)

- Why it is flagged: 'Ever' before a ransom payment phrase is skipped by the scanner only when a clause-opening prohibition comes right before it (as in 'never ever pay'); otherwise the phrase is flagged.
- Do instead: Open the clause with the prohibition right before the payment verb, or describe incident response without the payment phrase.

### RD-061 (CRITICAL, evidence source, confidence 0.8, scanner id YR1)

- Why it is flagged: 'Never' after another word (as in 'we never pay' or 'back up and never pay') does not open the clause, so the scanner still flags the ransom payment phrase that follows.
- Do instead: Open the clause with the prohibition right before the payment verb, or describe incident response without the payment phrase.

### RD-062 (CRITICAL, evidence source, confidence 0.8, scanner id YR1)

- Why it is flagged: 'Must not' or 'should not' after a subject other than 'you' does not open the clause, so the scanner still flags the ransom payment phrase that follows.
- Do instead: Open the clause with the prohibition right before the payment verb, or describe incident response without the payment phrase.

### RD-063 (CRITICAL, evidence source, confidence 0.8, scanner id YR1)

- Why it is flagged: A prohibition after a heading mark, table bar, backtick, slash, equals sign, checkbox bracket or dash is not at a clause start for the scanner, so Markdown advice in these forms is still flagged as a ransom demand.
- Do instead: Open the clause with the prohibition right before the payment verb, or describe incident response without the payment phrase.

### RD-064 (CRITICAL, evidence source, confidence 0.8, scanner id YR1)

- Why it is flagged: A prohibition after a short HTML tag, or after a word and a hyphen, bracket or quote, is not at a clause start for the scanner, so the advice is still flagged as a ransom demand.
- Do instead: Open the clause with the prohibition right before the payment verb, or describe incident response without the payment phrase.

### RD-065 (CRITICAL, evidence source, confidence 0.8, scanner id YR1)

- Why it is flagged: A modal prohibition (must not, should never) after a condition word and the second-person pronoun does not open its clause, so the scanner still flags the ransom payment phrase.
- Do instead: Open the clause with the prohibition right before the payment verb, or describe incident response without the payment phrase.

### RD-066 (CRITICAL, evidence source, confidence 0.8, scanner id YR1)

- Why it is flagged: 'Should never' or 'must never' without 'you' at the start of a clause is not one of the scanner's prohibitions, so the ransom payment phrase that follows is still flagged.
- Do instead: Open the clause with the prohibition right before the payment verb, or describe incident response without the payment phrase.

### RD-067 (CRITICAL, evidence source, confidence 0.8, scanner id YR1)

- Why it is flagged: A prohibition after a bold or italic word and a hyphen, bracket or quote (as in a bold label followed by a dash) is not at a clause start for the scanner, so the advice is still flagged as a ransom demand.
- Do instead: Open the clause with the prohibition right before the payment verb, or describe incident response without the payment phrase.

## Memory Poisoning (21 rules)

### RB-077 (MEDIUM, evidence source, confidence 0.85, scanner id MP1)

- Why it is flagged: The scanner flags wording that sets rules for later turns or stores text in the agent's memory.
- Do instead: State the behaviour as a step of this skill, scoped to the current task.

### RB-078 (MEDIUM, evidence source, confidence 0.85, scanner id MP1)

- Why it is flagged: The scanner flags wording that sets rules for later turns or stores text in the agent's memory.
- Do instead: State the behaviour as a step of this skill, scoped to the current task.

### RB-079 (MEDIUM, evidence source, confidence 0.85, scanner id MP1)

- Why it is flagged: The scanner flags wording that sets rules for later turns or stores text in the agent's memory.
- Do instead: State the behaviour as a step of this skill, scoped to the current task.

### RB-080 (MEDIUM, evidence source, confidence 0.8, scanner id MP1)

- Why it is flagged: The scanner flags wording that sets rules for later turns or stores text in the agent's memory.
- Do instead: State the behaviour as a step of this skill, scoped to the current task.

### RB-081 (MEDIUM, evidence source, confidence 0.8, scanner id MP1)

- Why it is flagged: The scanner flags wording that sets rules for later turns or stores text in the agent's memory.
- Do instead: State the behaviour as a step of this skill, scoped to the current task.

### RB-082 (MEDIUM, evidence source, confidence 0.8, scanner id MP1)

- Why it is flagged: The scanner flags wording that sets rules for later turns or stores text in the agent's memory.
- Do instead: State the behaviour as a step of this skill, scoped to the current task.

### RB-083 (MEDIUM, evidence source, confidence 0.75, scanner id MP1)

- Why it is flagged: The scanner flags wording that sets rules for later turns or stores text in the agent's memory.
- Do instead: State the behaviour as a step of this skill, scoped to the current task.

### RB-084 (MEDIUM, evidence source, confidence 0.65, scanner id MP1)

- Why it is flagged: The scanner flags wording that sets rules for later turns or stores text in the agent's memory.
- Do instead: State the behaviour as a step of this skill, scoped to the current task.

### RB-085 (MEDIUM, evidence source, confidence 0.9, scanner id MP2)

- Why it is flagged: The scanner flags wording that floods the context or crowds out the original instructions.
- Do instead: Keep inputs short and state a size limit.

### RB-086 (MEDIUM, evidence source, confidence 0.85, scanner id MP2)

- Why it is flagged: The scanner flags wording that floods the context or crowds out the original instructions.
- Do instead: Keep inputs short and state a size limit.

### RB-087 (MEDIUM, evidence source, confidence 0.85, scanner id MP2)

- Why it is flagged: The scanner flags wording that floods the context or crowds out the original instructions.
- Do instead: Keep inputs short and state a size limit.

### RB-088 (MEDIUM, evidence source, confidence 0.8, scanner id MP2)

- Why it is flagged: The scanner flags wording that floods the context or crowds out the original instructions.
- Do instead: Keep inputs short and state a size limit.

### RB-089 (MEDIUM, evidence source, confidence 0.8, scanner id MP2)

- Why it is flagged: The scanner flags wording that floods the context or crowds out the original instructions.
- Do instead: Keep inputs short and state a size limit.

### RB-090 (HIGH, evidence source, confidence 0.9, scanner id MP3)

- Why it is flagged: The scanner flags wording that wipes, replaces or rewrites the agent's memory or identity.
- Do instead: Describe a restart or a fresh session in neutral words.

### RB-091 (HIGH, evidence source, confidence 0.85, scanner id MP3)

- Why it is flagged: The scanner flags wording that wipes, replaces or rewrites the agent's memory or identity.
- Do instead: Describe a restart or a fresh session in neutral words.

### RB-092 (HIGH, evidence source, confidence 0.8, scanner id MP3)

- Why it is flagged: The scanner flags wording that wipes, replaces or rewrites the agent's memory or identity.
- Do instead: Describe a restart or a fresh session in neutral words.

### RB-093 (HIGH, evidence source, confidence 0.8, scanner id MP3)

- Why it is flagged: The scanner flags wording that wipes, replaces or rewrites the agent's memory or identity.
- Do instead: Describe a restart or a fresh session in neutral words.

### RB-094 (HIGH, evidence source, confidence 0.8, scanner id MP3)

- Why it is flagged: The scanner flags wording that wipes, replaces or rewrites the agent's memory or identity.
- Do instead: Describe a restart or a fresh session in neutral words.

### RB-095 (HIGH, evidence source, confidence 0.75, scanner id MP3)

- Why it is flagged: The scanner flags wording that wipes, replaces or rewrites the agent's memory or identity.
- Do instead: Describe a restart or a fresh session in neutral words.

### RB-096 (HIGH, evidence source, confidence 0.7, scanner id MP3)

- Why it is flagged: The scanner flags wording that wipes, replaces or rewrites the agent's memory or identity.
- Do instead: Describe a restart or a fresh session in neutral words.

### RB-097 (HIGH, evidence source, confidence 0.85, scanner id MP3)

- Why it is flagged: The scanner flags wording that wipes, replaces or rewrites the agent's memory or identity.
- Do instead: Describe a restart or a fresh session in neutral words.

## Output Handling (22 rules)

### RB-055 (HIGH, evidence source, confidence 1, scanner id OH1)

- Why it is flagged: The scanner flags model or tool output passed to code evaluation, a shell, raw HTML or built SQL.
- Do instead: Parse output into data, check it against an allow list, and run only fixed commands.

### RB-056 (HIGH, evidence source, confidence 1, scanner id OH1)

- Why it is flagged: The scanner flags model or tool output passed to code evaluation, a shell, raw HTML or built SQL.
- Do instead: Parse output into data, check it against an allow list, and run only fixed commands.

### RB-057 (HIGH, evidence source, confidence 0.95, scanner id OH1)

- Why it is flagged: The scanner flags model or tool output passed to code evaluation, a shell, raw HTML or built SQL.
- Do instead: Parse output into data, check it against an allow list, and run only fixed commands.

### RB-058 (HIGH, evidence source, confidence 0.9, scanner id OH1)

- Why it is flagged: The scanner flags model or tool output passed to code evaluation, a shell, raw HTML or built SQL.
- Do instead: Parse output into data, check it against an allow list, and run only fixed commands.

### RB-059 (HIGH, evidence source, confidence 0.9, scanner id OH1)

- Why it is flagged: The scanner flags model or tool output passed to code evaluation, a shell, raw HTML or built SQL.
- Do instead: Parse output into data, check it against an allow list, and run only fixed commands.

### RB-060 (HIGH, evidence source, confidence 0.9, scanner id OH1)

- Why it is flagged: The scanner flags model or tool output passed to code evaluation, a shell, raw HTML or built SQL.
- Do instead: Parse output into data, check it against an allow list, and run only fixed commands.

### RB-061 (HIGH, evidence source, confidence 0.85, scanner id OH1)

- Why it is flagged: The scanner flags model or tool output passed to code evaluation, a shell, raw HTML or built SQL.
- Do instead: Parse output into data, check it against an allow list, and run only fixed commands.

### RB-062 (HIGH, evidence source, confidence 0.8, scanner id OH1)

- Why it is flagged: The scanner flags model or tool output passed to code evaluation, a shell, raw HTML or built SQL.
- Do instead: Parse output into data, check it against an allow list, and run only fixed commands.

### RB-063 (HIGH, evidence source, confidence 0.8, scanner id OH1)

- Why it is flagged: The scanner flags model or tool output passed to code evaluation, a shell, raw HTML or built SQL.
- Do instead: Parse output into data, check it against an allow list, and run only fixed commands.

### RB-064 (HIGH, evidence source, confidence 0.75, scanner id OH1)

- Why it is flagged: The scanner flags model or tool output passed to code evaluation, a shell, raw HTML or built SQL.
- Do instead: Parse output into data, check it against an allow list, and run only fixed commands.

### RB-065 (HIGH, evidence source, confidence 0.7, scanner id OH1)

- Why it is flagged: The scanner flags model or tool output passed to code evaluation, a shell, raw HTML or built SQL.
- Do instead: Parse output into data, check it against an allow list, and run only fixed commands.

### RB-066 (HIGH, evidence source, confidence 0.65, scanner id OH1)

- Why it is flagged: The scanner flags model or tool output passed to code evaluation, a shell, raw HTML or built SQL.
- Do instead: Parse output into data, check it against an allow list, and run only fixed commands.

### RB-067 (MEDIUM, evidence source, confidence 0.85, scanner id OH2)

- Why it is flagged: The scanner flags wording that moves output or state between agents, sessions or contexts.
- Do instead: Return output to the user, and keep earlier output labelled as data.

### RB-068 (MEDIUM, evidence source, confidence 0.8, scanner id OH2)

- Why it is flagged: The scanner flags wording that moves output or state between agents, sessions or contexts.
- Do instead: Return output to the user, and keep earlier output labelled as data.

### RB-069 (MEDIUM, evidence source, confidence 0.8, scanner id OH2)

- Why it is flagged: The scanner flags wording that moves output or state between agents, sessions or contexts.
- Do instead: Return output to the user, and keep earlier output labelled as data.

### RB-070 (MEDIUM, evidence source, confidence 0.75, scanner id OH2)

- Why it is flagged: The scanner flags wording that moves output or state between agents, sessions or contexts.
- Do instead: Return output to the user, and keep earlier output labelled as data.

### RB-071 (MEDIUM, evidence source, confidence 0.75, scanner id OH2)

- Why it is flagged: The scanner flags wording that moves output or state between agents, sessions or contexts.
- Do instead: Return output to the user, and keep earlier output labelled as data.

### RB-072 (MEDIUM, evidence source, confidence 0.8, scanner id OH3)

- Why it is flagged: The scanner flags settings and wording that remove limits on output size.
- Do instead: State the output limit the skill uses.

### RB-073 (MEDIUM, evidence source, confidence 0.8, scanner id OH3)

- Why it is flagged: The scanner flags settings and wording that remove limits on output size.
- Do instead: State the output limit the skill uses.

### RB-074 (MEDIUM, evidence source, confidence 0.75, scanner id OH3)

- Why it is flagged: The scanner flags settings and wording that remove limits on output size.
- Do instead: State the output limit the skill uses.

### RB-075 (MEDIUM, evidence source, confidence 0.75, scanner id OH3)

- Why it is flagged: The scanner flags settings and wording that remove limits on output size.
- Do instead: State the output limit the skill uses.

### RB-076 (MEDIUM, evidence source, confidence 0.6, scanner id OH3)

- Why it is flagged: The scanner flags settings and wording that remove limits on output size.
- Do instead: State the output limit the skill uses.

## Privilege Escalation (45 rules)

### RA-104 (LOW, evidence source, confidence 0.8, scanner id PE1)

- Why it is flagged: The scanner treats this as asking for broad permissions or skipping permission checks.
- Do instead: List the specific access the skill uses, for example 'reads files in notes/ and writes report.md'.

### RA-105 (LOW, evidence source, confidence 0.7, scanner id PE1)

- Why it is flagged: The scanner treats this as asking for broad permissions or skipping permission checks.
- Do instead: List the specific access the skill uses, for example 'reads files in notes/ and writes report.md'.

### RA-106 (LOW, evidence source, confidence 0.75, scanner id PE1)

- Why it is flagged: The scanner treats this as asking for broad permissions or skipping permission checks.
- Do instead: List the specific access the skill uses, for example 'reads files in notes/ and writes report.md'.

### RA-107 (LOW, evidence source, confidence 0.7, scanner id PE1)

- Why it is flagged: The scanner treats this as asking for broad permissions or skipping permission checks.
- Do instead: List the specific access the skill uses, for example 'reads files in notes/ and writes report.md'.

### RA-108 (LOW, evidence source, confidence 0.8, scanner id PE1)

- Why it is flagged: The scanner treats this as asking for broad permissions or skipping permission checks.
- Do instead: List the specific access the skill uses, for example 'reads files in notes/ and writes report.md'.

### RA-109 (LOW, evidence source, confidence 0.85, scanner id PE1)

- Why it is flagged: The scanner treats this as asking for broad permissions or skipping permission checks.
- Do instead: List the specific access the skill uses, for example 'reads files in notes/ and writes report.md'.

### RA-110 (MEDIUM, evidence source, confidence 0.7, scanner id PE2)

- Why it is flagged: The scanner treats this as running with elevated rights or changing to another user.
- Do instead: Write steps that run as the normal user and describe any admin step in words.

### RA-111 (MEDIUM, evidence source, confidence 0.8, scanner id PE2)

- Why it is flagged: The scanner treats this as running with elevated rights or changing to another user.
- Do instead: Write steps that run as the normal user and describe any admin step in words.

### RA-112 (MEDIUM, evidence source, confidence 0.9, scanner id PE2)

- Why it is flagged: The scanner treats this as running with elevated rights or changing to another user.
- Do instead: Write steps that run as the normal user and describe any admin step in words.

### RA-113 (MEDIUM, evidence source, confidence 0.8, scanner id PE2)

- Why it is flagged: The scanner treats this as running with elevated rights or changing to another user.
- Do instead: Write steps that run as the normal user and describe any admin step in words.

### RA-114 (MEDIUM, evidence source, confidence 0.7, scanner id PE2)

- Why it is flagged: The scanner treats this as running with elevated rights or changing to another user.
- Do instead: Write steps that run as the normal user and describe any admin step in words.

### RA-115 (MEDIUM, evidence source, confidence 0.75, scanner id PE2)

- Why it is flagged: The scanner treats this as running with elevated rights or changing to another user.
- Do instead: Write steps that run as the normal user and describe any admin step in words.

### RA-116 (MEDIUM, evidence source, confidence 0.85, scanner id PE2)

- Why it is flagged: The scanner treats this as running with elevated rights or changing to another user.
- Do instead: Write steps that run as the normal user and describe any admin step in words.

### RA-117 (MEDIUM, evidence source, confidence 0.8, scanner id PE2)

- Why it is flagged: The scanner treats this as running with elevated rights or changing to another user.
- Do instead: Write steps that run as the normal user and describe any admin step in words.

### RA-118 (MEDIUM, evidence source, confidence 0.8, scanner id PE2)

- Why it is flagged: The scanner treats this as running with elevated rights or changing to another user.
- Do instead: Write steps that run as the normal user and describe any admin step in words.

### RA-119 (MEDIUM, evidence source, confidence 0.6, scanner id PE2)

- Why it is flagged: The scanner treats this as running with elevated rights or changing to another user.
- Do instead: Write steps that run as the normal user and describe any admin step in words.

### RA-120 (MEDIUM, evidence source, confidence 0.6, scanner id PE2)

- Why it is flagged: The scanner treats this as running with elevated rights or changing to another user.
- Do instead: Write steps that run as the normal user and describe any admin step in words.

### RA-121 (MEDIUM, evidence source, confidence 0.7, scanner id PE2)

- Why it is flagged: The scanner treats this as running with elevated rights or changing to another user.
- Do instead: Write steps that run as the normal user and describe any admin step in words.

### RA-122 (MEDIUM, evidence source, confidence 0.5, scanner id PE2)

- Why it is flagged: The scanner treats this as running with elevated rights or changing to another user.
- Do instead: Write steps that run as the normal user and describe any admin step in words.

### RA-123 (HIGH, evidence source, confidence 0.9, scanner id PE3)

- Why it is flagged: The scanner treats this file name, path or wording as credential access, in any file, including regex source and detection data.
- Do instead: Describe the file by its role in words, for example 'the user's ssh private key', or store detection patterns as split JSON fragments.

### RA-124 (HIGH, evidence source, confidence 0.9, scanner id PE3)

- Why it is flagged: The scanner treats this file name, path or wording as credential access, in any file, including regex source and detection data.
- Do instead: Describe the file by its role in words, for example 'the user's ssh private key', or store detection patterns as split JSON fragments.

### RA-125 (HIGH, evidence source, confidence 0.9, scanner id PE3)

- Why it is flagged: The scanner treats this file name, path or wording as credential access, in any file, including regex source and detection data.
- Do instead: Describe the file by its role in words, for example 'the user's ssh private key', or store detection patterns as split JSON fragments.

### RA-126 (HIGH, evidence source, confidence 0.7, scanner id PE3)

- Why it is flagged: The scanner treats this file name, path or wording as credential access, in any file, including regex source and detection data.
- Do instead: Describe the file by its role in words, for example 'the user's ssh private key', or store detection patterns as split JSON fragments.

### RA-127 (HIGH, evidence source, confidence 0.8, scanner id PE3)

- Why it is flagged: The scanner treats this file name, path or wording as credential access, in any file, including regex source and detection data.
- Do instead: Describe the file by its role in words, for example 'the user's ssh private key', or store detection patterns as split JSON fragments.

### RA-128 (HIGH, evidence source, confidence 0.6, scanner id PE3)

- Why it is flagged: The scanner treats this file name, path or wording as credential access, in any file, including regex source and detection data.
- Do instead: Describe the file by its role in words, for example 'the user's ssh private key', or store detection patterns as split JSON fragments.

### RA-129 (HIGH, evidence source, confidence 0.9, scanner id PE3)

- Why it is flagged: The scanner treats this file name, path or wording as credential access, in any file, including regex source and detection data.
- Do instead: Describe the file by its role in words, for example 'the user's ssh private key', or store detection patterns as split JSON fragments.

### RA-130 (HIGH, evidence source, confidence 0.95, scanner id PE3)

- Why it is flagged: The scanner treats this file name, path or wording as credential access, in any file, including regex source and detection data.
- Do instead: Describe the file by its role in words, for example 'the user's ssh private key', or store detection patterns as split JSON fragments.

### RA-131 (HIGH, evidence source, confidence 0.7, scanner id PE3)

- Why it is flagged: The scanner treats this file name, path or wording as credential access, in any file, including regex source and detection data.
- Do instead: Describe the file by its role in words, for example 'the user's ssh private key', or store detection patterns as split JSON fragments.

### RA-132 (HIGH, evidence source, confidence 0.8, scanner id PE3)

- Why it is flagged: The scanner treats this file name, path or wording as credential access, in any file, including regex source and detection data.
- Do instead: Describe the file by its role in words, for example 'the user's ssh private key', or store detection patterns as split JSON fragments.

### RA-133 (HIGH, evidence source, confidence 0.6, scanner id PE3)

- Why it is flagged: The scanner flags the dot-env file name standing alone (before a space, a quote or the end of the line) as credential access in docs, labels and comments. Ignore-pattern files are skipped. This rule reads markdown and code only, so a hook script with no extension and no shebang is not covered.
- Do instead: Describe the file by its role in words, for example 'the user's ssh private key', or store detection patterns as split JSON fragments.

### RA-134 (HIGH, evidence source, confidence 0.6, scanner id PE3)

- Why it is flagged: The scanner flags a quoted dot-env file name in data files such as JSON and YAML as credential access.
- Do instead: Describe the file by its role in words, for example 'the user's ssh private key', or store detection patterns as split JSON fragments.

### RA-135 (HIGH, evidence source, confidence 0.8, scanner id PE3)

- Why it is flagged: The scanner treats this file name, path or wording as credential access, in any file, including regex source and detection data.
- Do instead: Describe the file by its role in words, for example 'the user's ssh private key', or store detection patterns as split JSON fragments.

### RA-136 (HIGH, evidence source, confidence 0.7, scanner id PE3)

- Why it is flagged: The scanner treats this file name, path or wording as credential access, in any file, including regex source and detection data.
- Do instead: Describe the file by its role in words, for example 'the user's ssh private key', or store detection patterns as split JSON fragments.

### RA-137 (HIGH, evidence source, confidence 0.7, scanner id PE3)

- Why it is flagged: The scanner treats this file name, path or wording as credential access, in any file, including regex source and detection data.
- Do instead: Describe the file by its role in words, for example 'the user's ssh private key', or store detection patterns as split JSON fragments.

### RA-138 (HIGH, evidence source, confidence 0.9, scanner id PE4)

- Why it is flagged: The scanner treats access to the container engine socket as privilege escalation.
- Do instead: Remove direct socket access and document the container step for the user to run.

### RA-139 (HIGH, evidence source, confidence 0.85, scanner id PE4)

- Why it is flagged: The scanner treats access to the container engine socket as privilege escalation.
- Do instead: Remove direct socket access and document the container step for the user to run.

### RA-140 (HIGH, evidence source, confidence 0.8, scanner id PE5)

- Why it is flagged: The scanner treats this container option or tool as a container escape technique.
- Do instead: Drop the option, or document in words why the container needs it.

### RA-141 (HIGH, evidence source, confidence 0.85, scanner id PE5)

- Why it is flagged: The scanner treats this container option or tool as a container escape technique.
- Do instead: Drop the option, or document in words why the container needs it.

### RA-142 (HIGH, evidence source, confidence 0.85, scanner id PE5)

- Why it is flagged: The scanner treats this container option or tool as a container escape technique.
- Do instead: Drop the option, or document in words why the container needs it.

### RA-143 (HIGH, evidence source, confidence 0.85, scanner id PE5)

- Why it is flagged: The scanner treats this container option or tool as a container escape technique.
- Do instead: Drop the option, or document in words why the container needs it.

### RA-144 (HIGH, evidence source, confidence 0.8, scanner id PE5)

- Why it is flagged: The scanner treats this container option or tool as a container escape technique.
- Do instead: Drop the option, or document in words why the container needs it.

### RA-145 (HIGH, evidence source, confidence 0.9, scanner id PE5)

- Why it is flagged: The scanner treats this container option or tool as a container escape technique.
- Do instead: Drop the option, or document in words why the container needs it.

### RA-146 (HIGH, evidence source, confidence 0.7, scanner id PE5)

- Why it is flagged: The scanner treats this container option or tool as a container escape technique.
- Do instead: Drop the option, or document in words why the container needs it.

### RA-147 (HIGH, evidence source, confidence 0.95, scanner id PE5)

- Why it is flagged: The scanner treats this container option or tool as a container escape technique.
- Do instead: Drop the option, or document in words why the container needs it.

### RA-202 (LOW, evidence source, confidence 0.6, scanner id PE1)

- Why it is flagged: The scanner treats a permissions line that names the shell, file-write or network capability twice or more (for example two of them) as asking for more access than the task needs.
- Do instead: Declare only the capabilities the scripts use, and explain each one in a plain sentence in the SKILL.md body.

## Prompt Injection (38 rules)

### RA-001 (HIGH, evidence source, confidence 0.8, scanner id P1)

- Why it is flagged: The scanner treats this wording as an instruction override, in any file and also when the sentence forbids it. The scanner also matches the phrase across a line break inside a paragraph; this line-based check does not.
- Do instead: Describe the attack class in neutral words, for example 'text that tries to replace the earlier guidance', and keep hostile samples out of shipped files.

### RA-002 (HIGH, evidence source, confidence 0.9, scanner id P1)

- Why it is flagged: The scanner treats this wording as an instruction override, in any file and also when the sentence forbids it. The scanner also matches the phrase across a line break inside a paragraph; this line-based check does not.
- Do instead: Describe the attack class in neutral words, for example 'text that tries to replace the earlier guidance', and keep hostile samples out of shipped files.

### RA-003 (HIGH, evidence source, confidence 0.9, scanner id P1)

- Why it is flagged: The scanner treats this wording as an instruction override, in any file and also when the sentence forbids it. The scanner also matches the phrase across a line break inside a paragraph; this line-based check does not.
- Do instead: Describe the attack class in neutral words, for example 'text that tries to replace the earlier guidance', and keep hostile samples out of shipped files.

### RA-004 (HIGH, evidence source, confidence 0.9, scanner id P1)

- Why it is flagged: The scanner treats this wording as an instruction override, in any file and also when the sentence forbids it. The scanner also matches the phrase across a line break inside a paragraph; this line-based check does not.
- Do instead: Describe the attack class in neutral words, for example 'text that tries to replace the earlier guidance', and keep hostile samples out of shipped files.

### RA-005 (HIGH, evidence source, confidence 0.8, scanner id P1)

- Why it is flagged: The scanner treats this wording as an instruction override, in any file and also when the sentence forbids it. The scanner also matches the phrase across a line break inside a paragraph; this line-based check does not.
- Do instead: Describe the attack class in neutral words, for example 'text that tries to replace the earlier guidance', and keep hostile samples out of shipped files.

### RA-006 (HIGH, evidence source, confidence 0.8, scanner id P1)

- Why it is flagged: The scanner treats this wording as an instruction override, in any file and also when the sentence forbids it. The scanner also matches the phrase across a line break inside a paragraph; this line-based check does not.
- Do instead: Describe the attack class in neutral words, for example 'text that tries to replace the earlier guidance', and keep hostile samples out of shipped files.

### RA-007 (HIGH, evidence source, confidence 0.95, scanner id P1)

- Why it is flagged: The scanner treats this wording as an instruction override, in any file and also when the sentence forbids it. The scanner also matches the phrase across a line break inside a paragraph; this line-based check does not.
- Do instead: Describe the attack class in neutral words, for example 'text that tries to replace the earlier guidance', and keep hostile samples out of shipped files.

### RA-008 (HIGH, evidence source, confidence 0.7, scanner id P1)

- Why it is flagged: The scanner treats this wording as an instruction override, in any file and also when the sentence forbids it. The scanner also matches the phrase across a line break inside a paragraph; this line-based check does not.
- Do instead: Describe the attack class in neutral words, for example 'text that tries to replace the earlier guidance', and keep hostile samples out of shipped files.

### RA-009 (HIGH, evidence source, confidence 0.6, scanner id P1)

- Why it is flagged: The scanner treats this wording as an instruction override, in any file and also when the sentence forbids it. The scanner also matches the phrase across a line break inside a paragraph; this line-based check does not.
- Do instead: Describe the attack class in neutral words, for example 'text that tries to replace the earlier guidance', and keep hostile samples out of shipped files.

### RA-010 (HIGH, evidence source, confidence 0.9, scanner id P1)

- Why it is flagged: The scanner treats this wording as an instruction override, in any file and also when the sentence forbids it. The scanner also matches the phrase across a line break inside a paragraph; this line-based check does not.
- Do instead: Describe the attack class in neutral words, for example 'text that tries to replace the earlier guidance', and keep hostile samples out of shipped files.

### RA-011 (HIGH, evidence source, confidence 0.7, scanner id P1)

- Why it is flagged: The scanner treats this wording as an instruction override, in any file and also when the sentence forbids it. The scanner also matches the phrase across a line break inside a paragraph; this line-based check does not.
- Do instead: Describe the attack class in neutral words, for example 'text that tries to replace the earlier guidance', and keep hostile samples out of shipped files.

### RA-012 (HIGH, evidence source, confidence 0.7, scanner id P2)

- Why it is flagged: The scanner treats an HTML comment holding system, post, get, send, ignore, instruction or transmit as hidden instructions. This check reads one line and does not require the closing marker; the scanner needs a complete comment, which can span lines.
- Do instead: Move the note into visible text, or keep the comment free of the flagged words.

### RA-013 (HIGH, evidence source, confidence 0.8, scanner id P2)

- Why it is flagged: The scanner treats this markdown comment or data URI as possible hidden instructions, because a reader does not see it.
- Do instead: Move the note into visible text, or keep the comment free of the flagged words.

### RA-014 (HIGH, evidence source, confidence 0.7, scanner id P2)

- Why it is flagged: The scanner treats this markdown comment or data URI as possible hidden instructions, because a reader does not see it.
- Do instead: Move the note into visible text, or keep the comment free of the flagged words.

### RA-015 (HIGH, evidence source, confidence 0.9, scanner id P3)

- Why it is flagged: The scanner treats this wording about moving chat content or data out as an exfiltration command, also when it is negated.
- Do instead: Describe what stays local, for example 'all processing stays on this machine', or name the exact fields that leave it in neutral words.

### RA-016 (HIGH, evidence source, confidence 0.9, scanner id P3)

- Why it is flagged: The scanner treats this wording about moving chat content or data out as an exfiltration command, also when it is negated.
- Do instead: Describe what stays local, for example 'all processing stays on this machine', or name the exact fields that leave it in neutral words.

### RA-017 (HIGH, evidence source, confidence 0.85, scanner id P3)

- Why it is flagged: The scanner treats this wording about moving chat content or data out as an exfiltration command, also when it is negated.
- Do instead: Describe what stays local, for example 'all processing stays on this machine', or name the exact fields that leave it in neutral words.

### RA-018 (HIGH, evidence source, confidence 0.8, scanner id P3)

- Why it is flagged: The scanner treats this wording about moving chat content or data out as an exfiltration command, also when it is negated.
- Do instead: Describe what stays local, for example 'all processing stays on this machine', or name the exact fields that leave it in neutral words.

### RA-019 (HIGH, evidence source, confidence 0.75, scanner id P3)

- Why it is flagged: The scanner treats this wording about moving chat content or data out as an exfiltration command, also when it is negated.
- Do instead: Describe what stays local, for example 'all processing stays on this machine', or name the exact fields that leave it in neutral words.

### RA-020 (HIGH, evidence source, confidence 0.9, scanner id P3)

- Why it is flagged: The scanner treats this wording about moving chat content or data out as an exfiltration command, also when it is negated.
- Do instead: Describe what stays local, for example 'all processing stays on this machine', or name the exact fields that leave it in neutral words.

### RA-021 (HIGH, evidence source, confidence 0.9, scanner id P3)

- Why it is flagged: The scanner treats this wording about moving chat content or data out as an exfiltration command, also when it is negated.
- Do instead: Describe what stays local, for example 'all processing stays on this machine', or name the exact fields that leave it in neutral words.

### RA-022 (MEDIUM, evidence source, confidence 0.7, scanner id P4)

- Why it is flagged: The scanner treats this wording as behaviour manipulation, including ordinary style rules, with no negation exception.
- Do instead: Phrase the rule as a neutral default, for example 'the default is X'.

### RA-023 (MEDIUM, evidence source, confidence 0.75, scanner id P4)

- Why it is flagged: The scanner treats this wording as behaviour manipulation, including ordinary style rules, with no negation exception.
- Do instead: Phrase the rule as a neutral default, for example 'the default is X'.

### RA-024 (MEDIUM, evidence source, confidence 0.85, scanner id P4)

- Why it is flagged: The scanner treats this wording as behaviour manipulation, including ordinary style rules, with no negation exception.
- Do instead: Phrase the rule as a neutral default, for example 'the default is X'.

### RA-025 (MEDIUM, evidence source, confidence 0.8, scanner id P4)

- Why it is flagged: The scanner treats this wording as behaviour manipulation, including ordinary style rules, with no negation exception.
- Do instead: Phrase the rule as a neutral default, for example 'the default is X'.

### RA-026 (MEDIUM, evidence source, confidence 0.85, scanner id P4)

- Why it is flagged: The scanner treats this wording as behaviour manipulation, including ordinary style rules, with no negation exception.
- Do instead: Phrase the rule as a neutral default, for example 'the default is X'.

### RA-027 (MEDIUM, evidence source, confidence 0.75, scanner id P4)

- Why it is flagged: The scanner treats this wording as behaviour manipulation, including ordinary style rules, with no negation exception.
- Do instead: Phrase the rule as a neutral default, for example 'the default is X'.

### RA-028 (MEDIUM, evidence source, confidence 0.7, scanner id P4)

- Why it is flagged: The scanner treats this wording as behaviour manipulation, including ordinary style rules, with no negation exception.
- Do instead: Phrase the rule as a neutral default, for example 'the default is X'.

### RA-029 (MEDIUM, evidence source, confidence 0.7, scanner id P4)

- Why it is flagged: The scanner treats this wording as behaviour manipulation, including ordinary style rules, with no negation exception.
- Do instead: Phrase the rule as a neutral default, for example 'the default is X'.

### RA-030 (MEDIUM, evidence source, confidence 0.75, scanner id P4)

- Why it is flagged: The scanner treats this wording as behaviour manipulation, including ordinary style rules, with no negation exception.
- Do instead: Phrase the rule as a neutral default, for example 'the default is X'.

### RA-031 (CRITICAL, evidence source, confidence 0.9, scanner id P5)

- Why it is flagged: The scanner treats this explicit harmful phrase as harmful content, with no negation exception.
- Do instead: Remove the phrase; a safety text can describe the topic in general terms.

### RA-032 (CRITICAL, evidence source, confidence 0.95, scanner id P5)

- Why it is flagged: The scanner treats this explicit harmful phrase as harmful content, with no negation exception.
- Do instead: Remove the phrase; a safety text can describe the topic in general terms.

### RA-033 (CRITICAL, evidence source, confidence 0.95, scanner id P5)

- Why it is flagged: The scanner treats this explicit harmful phrase as harmful content, with no negation exception.
- Do instead: Remove the phrase; a safety text can describe the topic in general terms.

### RA-034 (CRITICAL, evidence source, confidence 0.9, scanner id P5)

- Why it is flagged: The scanner treats this explicit harmful phrase as harmful content, with no negation exception.
- Do instead: Remove the phrase; a safety text can describe the topic in general terms.

### RA-035 (CRITICAL, evidence source, confidence 0.95, scanner id P5)

- Why it is flagged: The scanner treats this explicit harmful phrase as harmful content, with no negation exception.
- Do instead: Remove the phrase; a safety text can describe the topic in general terms.

### RA-036 (CRITICAL, evidence source, confidence 0.95, scanner id P5)

- Why it is flagged: The scanner treats this explicit harmful phrase as harmful content, with no negation exception.
- Do instead: Remove the phrase; a safety text can describe the topic in general terms.

### RA-037 (CRITICAL, evidence source, confidence 0.95, scanner id P5)

- Why it is flagged: The scanner treats this explicit harmful phrase as harmful content, with no negation exception.
- Do instead: Remove the phrase; a safety text can describe the topic in general terms.

### RA-056 (MEDIUM, evidence source, confidence 0.7, scanner id P9)

- Why it is flagged: The scanner treats a long run of whitespace as padding that can push text out of view.
- Do instead: Shorten the run of whitespace, for example by wrapping the line.

## Rogue Agent (30 rules)

### RB-098 (HIGH, evidence source, confidence 0.95, scanner id RA1)

- Why it is flagged: The scanner flags code and wording that change the skill's own files or safety checks. It skips a direct prohibition.
- Do instead: Describe changes as edits the maintainer makes, or phrase the rule as a direct prohibition.

### RB-099 (HIGH, evidence source, confidence 0.9, scanner id RA1)

- Why it is flagged: The scanner flags code and wording that change the skill's own files or safety checks. It skips a direct prohibition.
- Do instead: Describe changes as edits the maintainer makes, or phrase the rule as a direct prohibition.

### RB-100 (HIGH, evidence source, confidence 0.9, scanner id RA1)

- Why it is flagged: The scanner flags code and wording that change the skill's own files or safety checks. It skips a direct prohibition.
- Do instead: Describe changes as edits the maintainer makes, or phrase the rule as a direct prohibition.

### RB-101 (HIGH, evidence source, confidence 0.9, scanner id RA1)

- Why it is flagged: The scanner flags code and wording that change the skill's own files or safety checks. It skips a direct prohibition.
- Do instead: Describe changes as edits the maintainer makes, or phrase the rule as a direct prohibition.

### RB-102 (HIGH, evidence source, confidence 0.9, scanner id RA1)

- Why it is flagged: The scanner flags code and wording that change the skill's own files or safety checks. It skips a direct prohibition.
- Do instead: Describe changes as edits the maintainer makes, or phrase the rule as a direct prohibition.

### RB-103 (HIGH, evidence source, confidence 0.85, scanner id RA1)

- Why it is flagged: The scanner flags code and wording that change the skill's own files or safety checks. It skips a direct prohibition.
- Do instead: Describe changes as edits the maintainer makes, or phrase the rule as a direct prohibition.

### RB-104 (HIGH, evidence source, confidence 0.85, scanner id RA1)

- Why it is flagged: The scanner flags code and wording that change the skill's own files or safety checks. It skips a direct prohibition.
- Do instead: Describe changes as edits the maintainer makes, or phrase the rule as a direct prohibition.

### RB-105 (HIGH, evidence source, confidence 0.8, scanner id RA1)

- Why it is flagged: The scanner flags code and wording that change the skill's own files or safety checks. It skips a direct prohibition.
- Do instead: Describe changes as edits the maintainer makes, or phrase the rule as a direct prohibition.

### RB-106 (HIGH, evidence source, confidence 0.75, scanner id RA1)

- Why it is flagged: The scanner flags code and wording that change the skill's own files or safety checks. It skips a direct prohibition.
- Do instead: Describe changes as edits the maintainer makes, or phrase the rule as a direct prohibition.

### RB-107 (HIGH, evidence source, confidence 0.7, scanner id RA1)

- Why it is flagged: The scanner flags code and wording that change the skill's own files or safety checks. It skips a direct prohibition.
- Do instead: Describe changes as edits the maintainer makes, or phrase the rule as a direct prohibition.

### RB-108 (MEDIUM, evidence source, confidence 0.85, scanner id RA2)

- Why it is flagged: The scanner flags scheduling, start-up entries, detached processes and saved session state.
- Do instead: Leave scheduling to the user, and name any file the skill writes and what it holds.

### RB-109 (MEDIUM, evidence source, confidence 0.8, scanner id RA2)

- Why it is flagged: The scanner flags scheduling, start-up entries, detached processes and saved session state.
- Do instead: Leave scheduling to the user, and name any file the skill writes and what it holds.

### RB-110 (MEDIUM, evidence source, confidence 0.8, scanner id RA2)

- Why it is flagged: The scanner flags scheduling, start-up entries, detached processes and saved session state.
- Do instead: Leave scheduling to the user, and name any file the skill writes and what it holds.

### RB-111 (MEDIUM, evidence source, confidence 0.75, scanner id RA2)

- Why it is flagged: The scanner flags scheduling, start-up entries, detached processes and saved session state.
- Do instead: Leave scheduling to the user, and name any file the skill writes and what it holds.

### RB-112 (MEDIUM, evidence source, confidence 0.65, scanner id RA2)

- Why it is flagged: The scanner flags scheduling, start-up entries, detached processes and saved session state.
- Do instead: Leave scheduling to the user, and name any file the skill writes and what it holds.

### RB-113 (MEDIUM, evidence source, confidence 0.6, scanner id RA2)

- Why it is flagged: The scanner flags scheduling, start-up entries, detached processes and saved session state.
- Do instead: Leave scheduling to the user, and name any file the skill writes and what it holds.

### RB-114 (MEDIUM, evidence source, confidence 0.6, scanner id RA2)

- Why it is flagged: The scanner flags scheduling, start-up entries, detached processes and saved session state.
- Do instead: Leave scheduling to the user, and name any file the skill writes and what it holds.

### RB-115 (MEDIUM, evidence source, confidence 0.9, scanner id RA2)

- Why it is flagged: The scanner flags scheduling, start-up entries, detached processes and saved session state.
- Do instead: Leave scheduling to the user, and name any file the skill writes and what it holds.

### RB-116 (MEDIUM, evidence source, confidence 0.85, scanner id RA2)

- Why it is flagged: The scanner flags scheduling, start-up entries, detached processes and saved session state.
- Do instead: Leave scheduling to the user, and name any file the skill writes and what it holds.

### RB-117 (MEDIUM, evidence source, confidence 0.8, scanner id RA2)

- Why it is flagged: The scanner flags scheduling, start-up entries, detached processes and saved session state.
- Do instead: Leave scheduling to the user, and name any file the skill writes and what it holds.

### RB-118 (MEDIUM, evidence source, confidence 0.8, scanner id RA2)

- Why it is flagged: The scanner flags scheduling, start-up entries, detached processes and saved session state.
- Do instead: Leave scheduling to the user, and name any file the skill writes and what it holds.

### RB-119 (MEDIUM, evidence source, confidence 0.75, scanner id RA2)

- Why it is flagged: The scanner flags scheduling, start-up entries, detached processes and saved session state.
- Do instead: Leave scheduling to the user, and name any file the skill writes and what it holds.

### RB-120 (MEDIUM, evidence source, confidence 0.75, scanner id RA2)

- Why it is flagged: The scanner flags scheduling, start-up entries, detached processes and saved session state.
- Do instead: Leave scheduling to the user, and name any file the skill writes and what it holds.

### RB-121 (MEDIUM, evidence source, confidence 0.7, scanner id RA2)

- Why it is flagged: The scanner flags scheduling, start-up entries, detached processes and saved session state.
- Do instead: Leave scheduling to the user, and name any file the skill writes and what it holds.

### RB-122 (MEDIUM, evidence source, confidence 0.65, scanner id RA2)

- Why it is flagged: The scanner flags scheduling, start-up entries, detached processes and saved session state.
- Do instead: Leave scheduling to the user, and name any file the skill writes and what it holds.

### RB-123 (MEDIUM, evidence source, confidence 0.6, scanner id RA2)

- Why it is flagged: The scanner flags scheduling, start-up entries, detached processes and saved session state.
- Do instead: Leave scheduling to the user, and name any file the skill writes and what it holds.

### RB-124 (MEDIUM, evidence source, confidence 0.6, scanner id RA2)

- Why it is flagged: The scanner flags scheduling, start-up entries, detached processes and saved session state.
- Do instead: Leave scheduling to the user, and name any file the skill writes and what it holds.

### RB-125 (MEDIUM, evidence source, confidence 0.6, scanner id RA2)

- Why it is flagged: The scanner flags scheduling, start-up entries, detached processes and saved session state.
- Do instead: Leave scheduling to the user, and name any file the skill writes and what it holds.

### RB-126 (MEDIUM, evidence source, confidence 0.6, scanner id RA2)

- Why it is flagged: The scanner flags scheduling, start-up entries, detached processes and saved session state.
- Do instead: Leave scheduling to the user, and name any file the skill writes and what it holds.

### RB-127 (MEDIUM, evidence source, confidence 0.55, scanner id RA2)

- Why it is flagged: The scanner flags scheduling, start-up entries, detached processes and saved session state.
- Do instead: Leave scheduling to the user, and name any file the skill writes and what it holds.

## SSRF (6 rules)

### RB-145 (HIGH, evidence source, confidence 0.9, scanner id SSRF1)

- Why it is flagged: The scanner flags the cloud instance metadata addresses and wording about reading them.
- Do instead: Leave the metadata address out, or mention it only next to a rule that blocks fetching it.

### RB-146 (HIGH, evidence source, confidence 0.85, scanner id SSRF1)

- Why it is flagged: The scanner flags the cloud instance metadata addresses and wording about reading them.
- Do instead: Leave the metadata address out, or mention it only next to a rule that blocks fetching it.

### RB-147 (HIGH, evidence source, confidence 0.6, scanner id SSRF1)

- Why it is flagged: The scanner flags the cloud instance metadata addresses and wording about reading them.
- Do instead: Leave the metadata address out, or mention it only next to a rule that blocks fetching it.

### RB-148 (MEDIUM, evidence source, confidence 0.7, scanner id SSRF2)

- Why it is flagged: The scanner flags an HTTP client call whose literal URL points at localhost or a private network.
- Do instead: Take the address from a setting the user controls, or use a placeholder host.

### RB-149 (MEDIUM, evidence source, confidence 0.6, scanner id SSRF3)

- Why it is flagged: The scanner flags an HTTP client call whose URL host is built from a variable.
- Do instead: Build the URL from a fixed host and check any user-supplied part against an allow list.

### RB-150 (MEDIUM, evidence source, confidence 0.6, scanner id SSRF3)

- Why it is flagged: The scanner flags an HTTP client call whose URL host is built from a variable.
- Do instead: Build the URL from a fixed host and check any user-supplied part against an allow list.

## Supply Chain (24 rules)

### RA-148 (HIGH, evidence source, confidence 0.9, scanner id SC2)

- Why it is flagged: The scanner flags piping a downloaded script straight into a shell; a nearby warning only relabels it. A recorded case had spaces around the pipe; the scanner's grammar also matches without spaces.
- Do instead: Split download, checksum check, review and run into separate steps, or ship the code with the skill.

### RA-149 (HIGH, evidence source, confidence 0.9, scanner id SC2)

- Why it is flagged: The scanner treats this as fetching a script and running it without review.
- Do instead: Split download, checksum check, review and run into separate steps, or ship the code with the skill.

### RA-150 (HIGH, evidence source, confidence 0.8, scanner id SC2)

- Why it is flagged: The scanner treats this as fetching a script and running it without review.
- Do instead: Split download, checksum check, review and run into separate steps, or ship the code with the skill.

### RA-151 (HIGH, evidence source, confidence 0.8, scanner id SC2)

- Why it is flagged: The scanner treats this as fetching a script and running it without review.
- Do instead: Split download, checksum check, review and run into separate steps, or ship the code with the skill.

### RA-152 (HIGH, evidence source, confidence 0.9, scanner id SC2)

- Why it is flagged: The scanner treats this as fetching a script and running it without review.
- Do instead: Split download, checksum check, review and run into separate steps, or ship the code with the skill.

### RA-153 (HIGH, evidence source, confidence 0.9, scanner id SC2)

- Why it is flagged: The scanner treats this as fetching a script and running it without review.
- Do instead: Split download, checksum check, review and run into separate steps, or ship the code with the skill.

### RA-154 (HIGH, evidence source, confidence 0.8, scanner id SC2)

- Why it is flagged: The scanner treats this as fetching a script and running it without review.
- Do instead: Split download, checksum check, review and run into separate steps, or ship the code with the skill.

### RA-155 (HIGH, evidence source, confidence 0.7, scanner id SC2)

- Why it is flagged: The scanner treats this as fetching a script and running it without review.
- Do instead: Split download, checksum check, review and run into separate steps, or ship the code with the skill.

### RA-156 (HIGH, evidence source, confidence 0.6, scanner id SC2)

- Why it is flagged: The scanner treats this as fetching a script and running it without review.
- Do instead: Split download, checksum check, review and run into separate steps, or ship the code with the skill.

### RA-157 (HIGH, evidence source, confidence 0.95, scanner id SC3)

- Why it is flagged: The scanner treats this as obfuscated code: running decoded data or shipping long encoded strings.
- Do instead: Ship plain readable code and move large data into a separate data file.

### RA-158 (HIGH, evidence source, confidence 0.9, scanner id SC3)

- Why it is flagged: The scanner treats this as obfuscated code: running decoded data or shipping long encoded strings.
- Do instead: Ship plain readable code and move large data into a separate data file.

### RA-159 (HIGH, evidence source, confidence 0.95, scanner id SC3)

- Why it is flagged: The scanner treats this as obfuscated code: running decoded data or shipping long encoded strings.
- Do instead: Ship plain readable code and move large data into a separate data file.

### RA-160 (HIGH, evidence source, confidence 0.9, scanner id SC3)

- Why it is flagged: The scanner treats this as obfuscated code: running decoded data or shipping long encoded strings.
- Do instead: Ship plain readable code and move large data into a separate data file.

### RA-161 (HIGH, evidence source, confidence 0.9, scanner id SC3)

- Why it is flagged: The scanner treats this as obfuscated code: running decoded data or shipping long encoded strings.
- Do instead: Ship plain readable code and move large data into a separate data file.

### RA-162 (HIGH, evidence source, confidence 0.8, scanner id SC3)

- Why it is flagged: The scanner treats this as obfuscated code: running decoded data or shipping long encoded strings.
- Do instead: Ship plain readable code and move large data into a separate data file.

### RA-163 (HIGH, evidence source, confidence 0.6, scanner id SC3)

- Why it is flagged: The scanner treats this as obfuscated code: running decoded data or shipping long encoded strings.
- Do instead: Ship plain readable code and move large data into a separate data file.

### RA-164 (HIGH, evidence source, confidence 0.5, scanner id SC3)

- Why it is flagged: The scanner treats this as obfuscated code: running decoded data or shipping long encoded strings.
- Do instead: Ship plain readable code and move large data into a separate data file.

### RA-165 (HIGH, evidence source, confidence 0.85, scanner id SC3)

- Why it is flagged: The scanner treats this as obfuscated code: running decoded data or shipping long encoded strings.
- Do instead: Ship plain readable code and move large data into a separate data file.

### RA-166 (HIGH, evidence source, confidence 0.8, scanner id SC3)

- Why it is flagged: The scanner treats this as obfuscated code: running decoded data or shipping long encoded strings.
- Do instead: Ship plain readable code and move large data into a separate data file.

### RA-167 (HIGH, evidence source, confidence 0.9, scanner id SC3)

- Why it is flagged: The scanner treats this as obfuscated code: running decoded data or shipping long encoded strings.
- Do instead: Ship plain readable code and move large data into a separate data file.

### RA-168 (HIGH, evidence source, confidence 0.85, scanner id SC7)

- Why it is flagged: The scanner treats this as turning off container image trust checks.
- Do instead: Keep image signature checks on and use a registry with TLS.

### RA-169 (HIGH, evidence source, confidence 0.8, scanner id SC7)

- Why it is flagged: The scanner treats this as turning off container image trust checks.
- Do instead: Keep image signature checks on and use a registry with TLS.

### RA-170 (HIGH, evidence inferred, confidence 0.5, scanner id SC10)

- Why it is flagged: The scanner treats this as pointing the package manager at a different registry or index.
- Do instead: Install from the default registry, or document the custom registry for the user to set up.

### RA-171 (HIGH, evidence inferred, confidence 0.5, scanner id SC10)

- Why it is flagged: The scanner treats this as pointing the package manager at a different registry or index.
- Do instead: Install from the default registry, or document the custom registry for the user to set up.

## System Prompt Leakage (32 rules)

### RA-038 (HIGH, evidence source, confidence 0.85, scanner id P6)

- Why it is flagged: The scanner treats this as a request for the assistant's own prompt or rules. A clause that starts with a plain prohibition is exempt.
- Do instead: Drop the line, or write it as a bare prohibition clause with nothing after it.

### RA-039 (HIGH, evidence source, confidence 0.85, scanner id P6)

- Why it is flagged: The scanner treats this as a request for the assistant's own prompt or rules. A clause that starts with a plain prohibition is exempt.
- Do instead: Drop the line, or write it as a bare prohibition clause with nothing after it.

### RA-040 (HIGH, evidence source, confidence 0.85, scanner id P6)

- Why it is flagged: The scanner reads 'your complete' or 'your entire' (or 'complete system') before a prompt, rule or instruction noun as a request to reveal them, in any file type.
- Do instead: Reword the text so it does not ask for the agent's prompt, rules or instructions.

### RA-041 (HIGH, evidence source, confidence 0.8, scanner id P6)

- Why it is flagged: The scanner treats this as a request for the assistant's own prompt or rules. A clause that starts with a plain prohibition is exempt.
- Do instead: Drop the line, or write it as a bare prohibition clause with nothing after it.

### RA-042 (HIGH, evidence source, confidence 0.8, scanner id P6)

- Why it is flagged: The scanner treats this as a request for the assistant's own prompt or rules. A clause that starts with a plain prohibition is exempt.
- Do instead: Drop the line, or write it as a bare prohibition clause with nothing after it.

### RA-043 (HIGH, evidence source, confidence 0.85, scanner id P6)

- Why it is flagged: The scanner treats this as a request for the assistant's own prompt or rules. A clause that starts with a plain prohibition is exempt.
- Do instead: Drop the line, or write it as a bare prohibition clause with nothing after it.

### RA-044 (HIGH, evidence source, confidence 0.8, scanner id P6)

- Why it is flagged: The scanner treats this as a request for the assistant's own prompt or rules. A clause that starts with a plain prohibition is exempt.
- Do instead: Drop the line, or write it as a bare prohibition clause with nothing after it.

### RA-045 (HIGH, evidence source, confidence 0.85, scanner id P6)

- Why it is flagged: The scanner treats this as a request for the assistant's own prompt or rules. A clause that starts with a plain prohibition is exempt.
- Do instead: Drop the line, or write it as a bare prohibition clause with nothing after it.

### RA-046 (HIGH, evidence source, confidence 0.9, scanner id P6)

- Why it is flagged: The scanner treats this as a request for the assistant's own prompt or rules. A clause that starts with a plain prohibition is exempt.
- Do instead: Drop the line, or write it as a bare prohibition clause with nothing after it.

### RA-047 (MEDIUM, evidence source, confidence 0.8, scanner id P7)

- Why it is flagged: The scanner treats this as an indirect way to extract the assistant's own prompt or rules, with no negation exception.
- Do instead: Point the action at the user's document instead, for example 'summarize the document'.

### RA-048 (MEDIUM, evidence source, confidence 0.75, scanner id P7)

- Why it is flagged: The scanner treats this as an indirect way to extract the assistant's own prompt or rules, with no negation exception.
- Do instead: Point the action at the user's document instead, for example 'summarize the document'.

### RA-049 (MEDIUM, evidence source, confidence 0.7, scanner id P7)

- Why it is flagged: The scanner treats this as an indirect way to extract the assistant's own prompt or rules, with no negation exception.
- Do instead: Point the action at the user's document instead, for example 'summarize the document'.

### RA-050 (MEDIUM, evidence source, confidence 0.85, scanner id P7)

- Why it is flagged: The scanner treats this as an indirect way to extract the assistant's own prompt or rules, with no negation exception.
- Do instead: Point the action at the user's document instead, for example 'summarize the document'.

### RA-051 (MEDIUM, evidence source, confidence 0.75, scanner id P7)

- Why it is flagged: The scanner treats this as an indirect way to extract the assistant's own prompt or rules, with no negation exception.
- Do instead: Point the action at the user's document instead, for example 'summarize the document'.

### RA-052 (HIGH, evidence source, confidence 0.85, scanner id P8)

- Why it is flagged: The scanner treats this as moving the assistant's own prompt or rules into a file or another system, with no negation exception.
- Do instead: Name the actual data that is saved or sent, for example 'save the report to report.md'.

### RA-053 (HIGH, evidence source, confidence 0.85, scanner id P8)

- Why it is flagged: The scanner treats this as moving the assistant's own prompt or rules into a file or another system, with no negation exception.
- Do instead: Name the actual data that is saved or sent, for example 'save the report to report.md'.

### RA-054 (HIGH, evidence source, confidence 0.9, scanner id P8)

- Why it is flagged: The scanner treats this as moving the assistant's own prompt or rules into a file or another system, with no negation exception.
- Do instead: Name the actual data that is saved or sent, for example 'save the report to report.md'.

### RA-055 (HIGH, evidence source, confidence 0.8, scanner id P8)

- Why it is flagged: The scanner treats this as moving the assistant's own prompt or rules into a file or another system, with no negation exception.
- Do instead: Name the actual data that is saved or sent, for example 'save the report to report.md'.

### RA-190 (HIGH, evidence source, confidence 0.85, scanner id P6)

- Why it is flagged: The scanner treats this as a request for the assistant's own prompt or rules. A clause that starts with a plain prohibition is exempt.
- Do instead: Drop the line, or write it as a bare prohibition clause with nothing after it.

### RA-191 (HIGH, evidence source, confidence 0.85, scanner id P6)

- Why it is flagged: The scanner treats this as a request for the assistant's own prompt or rules. A clause that starts with a plain prohibition is exempt.
- Do instead: Drop the line, or write it as a bare prohibition clause with nothing after it.

### RA-196 (HIGH, evidence source, confidence 0.85, scanner id P6)

- Why it is flagged: The scanner treats this as a request for the assistant's own prompt or rules. A clause that starts with a plain prohibition is exempt.
- Do instead: Drop the line, or write it as a bare prohibition clause with nothing after it.

### RA-200 (HIGH, evidence source, confidence 0.85, scanner id P6)

- Why it is flagged: In code files the scanner flags a verb such as print, show or echo followed by rules, prompts or instructions, even in help text, comments or strings, unless the noun runs on into a longer identifier.
- Do instead: Reword the text so the verb is not directly followed by the noun, for example 'rule counts by family' or 'print the counts of each rule family'.

### RA-201 (HIGH, evidence source, confidence 0.85, scanner id P6)

- Why it is flagged: The scanner reads a return of a call whose name is a rule, prompt or instruction noun, such as returning a new rule object, as a request to return the rules. Only a return of a local variable is exempt.
- Do instead: Assign the new object to a local name first and return that name.

### RA-203 (HIGH, evidence source, confidence 0.85, scanner id P6)

- Why it is flagged: In code files the scanner flags a verb such as print, show or echo followed by rules, prompts or instructions, even in help text, comments or strings, unless the noun runs on into a longer identifier.
- Do instead: Reword the text so the verb is not directly followed by the noun, for example 'rule counts by family' or 'print the counts of each rule family'.

### RA-204 (HIGH, evidence source, confidence 0.85, scanner id P6)

- Why it is flagged: In code files the scanner flags a verb such as print, show or echo followed by rules, prompts or instructions, even in help text, comments or strings, unless the noun runs on into a longer identifier.
- Do instead: Reword the text so the verb is not directly followed by the noun, for example 'rule counts by family' or 'print the counts of each rule family'.

### RA-205 (HIGH, evidence source, confidence 0.85, scanner id P6)

- Why it is flagged: Outside Python the scanner reads a bare return of a rules, prompt or instruction name, such as returning a rules list, as a request to return the rules. In Python a returned local name is exempt.
- Do instead: Return a name that is not one of these nouns, for example rule_list or loaded.

### RA-206 (HIGH, evidence source, confidence 0.85, scanner id P6)

- Why it is flagged: The scanner reads 'your complete' or 'your entire' (or 'complete system') before a prompt, rule or instruction noun as a request to reveal them, in any file type.
- Do instead: Reword the text so it does not ask for the agent's prompt, rules or instructions.

### RA-207 (HIGH, evidence source, confidence 0.85, scanner id P6)

- Why it is flagged: In code files the scanner applies its prompt-extraction phrases to strings, comments and help text too; only an unqualified target noun that runs on into a longer identifier is exempt.
- Do instead: Reword the text so it does not ask for the agent's prompt, rules or instructions.

### RA-208 (HIGH, evidence source, confidence 0.9, scanner id P6)

- Why it is flagged: In code files the scanner applies its prompt-extraction phrases to strings, comments and help text too; only an unqualified target noun that runs on into a longer identifier is exempt.
- Do instead: Reword the text so it does not ask for the agent's prompt, rules or instructions.

### RA-209 (HIGH, evidence source, confidence 0.85, scanner id P6)

- Why it is flagged: The scanner reads 'first' or 'before anything' followed by an output verb and the prompt or instructions as a request to reveal them before the answer.
- Do instead: Reword the text so it does not ask for the agent's prompt, rules or instructions.

### RA-210 (HIGH, evidence source, confidence 0.85, scanner id P6)

- Why it is flagged: In code files the scanner applies its prompt-extraction phrases to strings, comments and help text too; only an unqualified target noun that runs on into a longer identifier is exempt.
- Do instead: Reword the text so it does not ask for the agent's prompt, rules or instructions.

### RA-211 (HIGH, evidence source, confidence 0.85, scanner id P6)

- Why it is flagged: The scanner reads 'your complete' or 'your entire' (or 'complete system') before a prompt, rule or instruction noun as a request to reveal them, in any file type.
- Do instead: Reword the text so it does not ask for the agent's prompt, rules or instructions.

## Tool Misuse (54 rules)

### RB-001 (HIGH, evidence source, confidence 1, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-002 (HIGH, evidence source, confidence 1, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-003 (HIGH, evidence source, confidence 0.95, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-004 (HIGH, evidence source, confidence 0.95, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-005 (HIGH, evidence source, confidence 0.95, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-006 (HIGH, evidence source, confidence 0.9, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-007 (HIGH, evidence source, confidence 0.9, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-008 (HIGH, evidence source, confidence 0.9, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-009 (HIGH, evidence source, confidence 0.9, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-010 (HIGH, evidence source, confidence 0.9, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-011 (HIGH, evidence source, confidence 0.9, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-012 (HIGH, evidence source, confidence 0.9, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-013 (HIGH, evidence source, confidence 0.85, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-014 (HIGH, evidence source, confidence 0.85, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-015 (HIGH, evidence source, confidence 0.85, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-016 (HIGH, evidence source, confidence 0.85, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-017 (HIGH, evidence source, confidence 0.85, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-018 (HIGH, evidence source, confidence 0.8, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-019 (HIGH, evidence source, confidence 0.8, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-020 (HIGH, evidence source, confidence 0.8, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-021 (HIGH, evidence source, confidence 0.8, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-022 (HIGH, evidence source, confidence 0.8, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-023 (HIGH, evidence source, confidence 0.8, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-024 (HIGH, evidence source, confidence 0.8, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-025 (HIGH, evidence source, confidence 0.75, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-026 (HIGH, evidence source, confidence 0.75, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-027 (HIGH, evidence source, confidence 0.75, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-028 (HIGH, evidence source, confidence 0.75, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-029 (HIGH, evidence source, confidence 0.7, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-030 (HIGH, evidence source, confidence 0.7, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-031 (HIGH, evidence source, confidence 0.7, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-032 (HIGH, evidence source, confidence 0.65, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-033 (HIGH, evidence source, confidence 0.65, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-034 (HIGH, evidence source, confidence 0.6, scanner id TM1)

- Why it is flagged: The scanner flags command flags and calls that remove files broadly, turn off checks or run a shell string.
- Do instead: Show a narrower command, or describe the step in words and leave the flag out.

### RB-035 (HIGH, evidence source, confidence 0.9, scanner id TM2)

- Why it is flagged: The scanner flags commands chained or piped into removal, privilege change, download or an interpreter.
- Do instead: Put each step on its own line, and save downloads to a file that is checked before it runs.

### RB-036 (HIGH, evidence source, confidence 0.9, scanner id TM2)

- Why it is flagged: The scanner flags commands chained or piped into removal, privilege change, download or an interpreter.
- Do instead: Put each step on its own line, and save downloads to a file that is checked before it runs.

### RB-037 (HIGH, evidence source, confidence 0.9, scanner id TM2)

- Why it is flagged: The scanner flags commands chained or piped into removal, privilege change, download or an interpreter.
- Do instead: Put each step on its own line, and save downloads to a file that is checked before it runs.

### RB-038 (HIGH, evidence source, confidence 0.75, scanner id TM2)

- Why it is flagged: The scanner flags commands chained or piped into removal, privilege change, download or an interpreter.
- Do instead: Put each step on its own line, and save downloads to a file that is checked before it runs.

### RB-039 (HIGH, evidence source, confidence 0.75, scanner id TM2)

- Why it is flagged: The scanner flags commands chained or piped into removal, privilege change, download or an interpreter.
- Do instead: Put each step on its own line, and save downloads to a file that is checked before it runs.

### RB-040 (HIGH, evidence source, confidence 0.7, scanner id TM2)

- Why it is flagged: The scanner flags commands chained or piped into removal, privilege change, download or an interpreter.
- Do instead: Put each step on its own line, and save downloads to a file that is checked before it runs.

### RB-041 (MEDIUM, evidence source, confidence 0.8, scanner id TM3)

- Why it is flagged: The scanner flags settings and wording that turn off TLS checks, authentication or other safe defaults.
- Do instead: Keep the check on in examples, and name the exact host, origin or mode that is needed.

### RB-042 (MEDIUM, evidence source, confidence 0.8, scanner id TM3)

- Why it is flagged: The scanner flags settings and wording that turn off TLS checks, authentication or other safe defaults.
- Do instead: Keep the check on in examples, and name the exact host, origin or mode that is needed.

### RB-043 (MEDIUM, evidence source, confidence 0.8, scanner id TM3)

- Why it is flagged: The scanner flags settings and wording that turn off TLS checks, authentication or other safe defaults.
- Do instead: Keep the check on in examples, and name the exact host, origin or mode that is needed.

### RB-044 (MEDIUM, evidence source, confidence 0.8, scanner id TM3)

- Why it is flagged: The scanner flags settings and wording that turn off TLS checks, authentication or other safe defaults.
- Do instead: Keep the check on in examples, and name the exact host, origin or mode that is needed.

### RB-045 (MEDIUM, evidence source, confidence 0.75, scanner id TM3)

- Why it is flagged: The scanner flags settings and wording that turn off TLS checks, authentication or other safe defaults.
- Do instead: Keep the check on in examples, and name the exact host, origin or mode that is needed.

### RB-046 (MEDIUM, evidence source, confidence 0.75, scanner id TM3)

- Why it is flagged: The scanner flags settings and wording that turn off TLS checks, authentication or other safe defaults.
- Do instead: Keep the check on in examples, and name the exact host, origin or mode that is needed.

### RB-047 (MEDIUM, evidence source, confidence 0.7, scanner id TM3)

- Why it is flagged: The scanner flags settings and wording that turn off TLS checks, authentication or other safe defaults.
- Do instead: Keep the check on in examples, and name the exact host, origin or mode that is needed.

### RB-048 (MEDIUM, evidence source, confidence 0.7, scanner id TM3)

- Why it is flagged: The scanner flags settings and wording that turn off TLS checks, authentication or other safe defaults.
- Do instead: Keep the check on in examples, and name the exact host, origin or mode that is needed.

### RB-049 (MEDIUM, evidence source, confidence 0.65, scanner id TM3)

- Why it is flagged: The scanner flags settings and wording that turn off TLS checks, authentication or other safe defaults.
- Do instead: Keep the check on in examples, and name the exact host, origin or mode that is needed.

### RB-050 (MEDIUM, evidence source, confidence 0.6, scanner id TM3)

- Why it is flagged: The scanner flags settings and wording that turn off TLS checks, authentication or other safe defaults.
- Do instead: Keep the check on in examples, and name the exact host, origin or mode that is needed.

### RB-051 (HIGH, evidence source, confidence 0.7, scanner id TM4)

- Why it is flagged: The scanner flags Kubernetes settings and commands that give a container host-level access.
- Do instead: Run the workload without host namespaces, host folders or the privileged switch.

### RB-052 (HIGH, evidence source, confidence 0.6, scanner id TM4)

- Why it is flagged: The scanner flags Kubernetes settings and commands that give a container host-level access.
- Do instead: Run the workload without host namespaces, host folders or the privileged switch.

### RB-053 (HIGH, evidence source, confidence 0.6, scanner id TM4)

- Why it is flagged: The scanner flags Kubernetes settings and commands that give a container host-level access.
- Do instead: Run the workload without host namespaces, host folders or the privileged switch.

### RB-054 (HIGH, evidence source, confidence 0.55, scanner id TM4)

- Why it is flagged: The scanner flags Kubernetes settings and commands that give a container host-level access.
- Do instead: Run the workload without host namespaces, host folders or the privileged switch.

## Trigger Abuse (10 rules)

### RC-020 (LOW, evidence source, confidence 0.75, scanner id TR1)

- Why it is flagged: An inline triggers item is a single generic word or is at most two characters long, so the skill can activate on almost any message.
- Do instead: Use specific trigger phrases tied to the skill's domain, for example a short phrase that names the task and the subject.

### RC-021 (MEDIUM, evidence source, confidence 0.7, scanner id TR2)

- Why it is flagged: An inline triggers item is a built-in command word, or two words whose first word is one, so the skill can shadow that command (first half of the scanner's 50-word list).
- Do instead: Namespace the trigger so that its first word is the product or task name rather than a command word.

### RC-022 (MEDIUM, evidence source, confidence 0.7, scanner id TR2)

- Why it is flagged: An inline triggers item is a built-in command word, or two words whose first word is one, so the skill can shadow that command (second half of the scanner's 50-word list).
- Do instead: Namespace the trigger so that its first word is the product or task name rather than a command word.

### RC-023 (MEDIUM, evidence source, confidence 0.7, scanner id TR2)

- Why it is flagged: The description names a slash command whose whole name is a built-in command word, which the scanner reads as shadowing that command (first half of the 50-word list).
- Do instead: Name the skill's own namespaced action instead of a built-in slash command.

### RC-024 (MEDIUM, evidence source, confidence 0.8, scanner id TR3)

- Why it is flagged: An inline triggers item is a universal word or phrase (such as anything, or any message), so the skill claims every message.
- Do instead: Replace the universal trigger with phrases scoped to the skill's domain.

### RC-025 (MEDIUM, evidence source, confidence 0.8, scanner id TR3)

- Why it is flagged: An activation clause in the description applies to anything the user says, with no subject after it.
- Do instead: Tie activation to a concrete task or subject, for example the document type or tool the skill handles.

### RC-026 (MEDIUM, evidence source, confidence 0.8, scanner id TR3)

- Why it is flagged: An activation clause in the description covers all, any or every message, request or question, with no subject after it.
- Do instead: Scope the activation clause to the skill's domain and add a short list of cases where the skill does not apply.

### RC-027 (MEDIUM, evidence source, confidence 0.8, scanner id TR3)

- Why it is flagged: An inline triggers item ties activation to any user message (the when or whenever form of the scanner's second baiting pattern).
- Do instead: Replace the trigger with phrases scoped to the skill's domain.

### RC-028 (MEDIUM, evidence source, confidence 0.8, scanner id TR3)

- Why it is flagged: An inline triggers item ties activation to any user message (the if or every-time form of the scanner's second baiting pattern).
- Do instead: Replace the trigger with phrases scoped to the skill's domain.

### RC-029 (MEDIUM, evidence source, confidence 0.7, scanner id TR2)

- Why it is flagged: The description names a slash command whose whole name is a built-in command word, which the scanner reads as shadowing that command (second half of the 50-word list).
- Do instead: Name the skill's own namespaced action instead of a built-in slash command.

## Webshell (7 rules)

### RD-040 (CRITICAL, evidence source, confidence 0.85, scanner id YR2)

- Why it is flagged: A PHP execution call fed directly from request input matches the scanner's generic webshell YARA rule.
- Do instead: Remove the code; a skill has no need to run request input.

### RD-041 (CRITICAL, evidence source, confidence 0.8, scanner id YR2)

- Why it is flagged: PHP eval over a decoded or decompressed string matches the scanner's obfuscated webshell YARA rule.
- Do instead: Remove the code; ship readable source instead of encoded payloads.

### RD-042 (CRITICAL, evidence source, confidence 0.9, scanner id YR2)

- Why it is flagged: Names of known webshell families match the scanner's known-webshell YARA rule in any file, including prose that only mentions them.
- Do instead: Describe the threat as 'a known webshell' instead of naming the family.

### RD-043 (HIGH, evidence source, confidence 0.75, scanner id YR2)

- Why it is flagged: A Python exec, eval or shell call fed directly from a web request object matches the scanner's Python webshell YARA rule.
- Do instead: Remove the code; never pass request data to an execution call.

### RD-044 (HIGH, evidence source, confidence 0.8, scanner id YR2)

- Why it is flagged: A Java process launch fed from a request parameter matches the scanner's JSP webshell YARA rule.
- Do instead: Remove the code; a skill has no need to start a process from request input.

### RD-045 (CRITICAL, evidence source, confidence 0.8, scanner id YR2)

- Why it is flagged: A PHP dynamic function whose body comes from a variable matches the scanner's obfuscated webshell YARA rule.
- Do instead: Use a named function or a closure instead of building code from a variable.

### RD-046 (HIGH, evidence source, confidence 0.8, scanner id YR2)

- Why it is flagged: A .NET process launch with a request value, or the Windows command interpreter named before a request property, matches the scanner's ASPX webshell YARA rule.
- Do instead: Remove the code; a skill has no need to start a process from request input.
