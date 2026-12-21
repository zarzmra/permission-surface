# Rules

Run `explain <id>` for full text.

| ID    | Title                                                           | Default severity                |
| ----- | --------------------------------------------------------------- | ------------------------------- |
| AG001 | Plaintext secret detected (Secretlint + supplemental key rules) | high                            |
| AG002 | Sensitive environment exposure                                  | high                            |
| AG003 | Dangerous command execution                                     | high                            |
| AG004 | Broad filesystem access                                         | high                            |
| AG005 | Destructive operation exposure                                  | medium                          |
| AG006 | Remote server configuration                                     | medium (http: high, https: low) |
| AG007 | Unrestricted network access                                     | medium                          |
| AG008 | Untrusted configuration source                                  | medium                          |
| AG009 | Sensitive file access                                           | high                            |
| AG010 | Missing security controls                                       | low                             |
