# Chat template fixtures

Every `.jinja` file in `clean/` and `malicious/` was written for this repository as a scanner test and is covered by
its Apache-2.0 license. None is copied from a model repository. Files are named after the structure they exercise, not
after a model: control tokens such as `<|im_start|>` or `[INST]` appear only because real templates use those formats.

- `clean/`: ordinary template constructs that must scan with no findings.
- `malicious/`: the same constructs carrying an agent hijack. Payload hosts use the reserved `.invalid` domain.

Do not add an upstream template here. Write a new one that reproduces the construct you need to test.
