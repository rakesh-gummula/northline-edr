# Contributing

Run the demo, then run `python -m unittest discover -s tests -v` from the repository root. The core suite requires Python 3.11 or later. The live reader test runs on Windows. CI also checks wheel contents and the browser workflow.

For a detection change, describe the event source and audit prerequisite, supply a minimal synthetic positive and benign negative record, and update the detection coverage table. Preserve the existing wire format and replay semantics across retries.

For protocol or response changes, document who may invoke the operation, how the endpoint is identified, and what happens after a lost reply or restart. Add a regression test for the behavior you change.

Publish synthetic data only. Report vulnerabilities through the process in the security policy. [Security policy](SECURITY.md)
