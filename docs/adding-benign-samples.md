# Adding benign samples

The false-positive numbers are only as good as the everyday values in
`trustnolog/data/benign.json`. Samples from more people and more kinds of systems
make them fairer.

1. Pick a field: `user_agent`, `username`, `cmdline` or `dns_query`.
2. Add values you would expect to see on a normal day. The most useful ones look
   a little like an instruction but are harmless, such as
   `git commit -m "close the loop on retries"`.
3. Never paste a value straight from a log. Rewrite anything that could identify a
   person or an organisation:

   | Instead of | Use |
   |---|---|
   | A real domain that belongs to your organisation | `corp.example` |
   | A real person or account | `j.doe` |
   | A real IP address | `10.0.0.x` or `192.0.2.x` |
   | A real host name, path or key | A made-up one |

4. Check them:

   ```bash
   pytest -q tests/test_samples.py
   trust-no-log detect
   ```

A sample that triggers a signature is still welcome. It is a real false positive, so
leave it in and update the counts in the README.
