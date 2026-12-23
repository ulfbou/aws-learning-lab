# Architecture decisions and precedence

The repository is an independent AWS learning-lab collection. Lab structure, Python-first entrypoint/library separation, explicit safety, honest evidence and external local state are the primary architectural constraints.

The later configure-first discussion refines **how environment preparation should be implemented**. It does not replace the independent-lab architecture, authorize a general framework, or require a configure implementation in the initial commit.

Future commands: extensionless `bin/` interfaces, Python in `lib/python/`, sourced Bash in `lib/shell/`. Keep IAM examples as evidence and learning references, not an excuse to copy live account state into source control.

The first commit should contain only the scaffold. Implementation and validation tools arrive in bounded later increments.
