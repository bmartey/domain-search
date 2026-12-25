# Contributing

Bug reports, ideas and small fixes are welcome.

## Before you share anything

Never put real domain names, host names, addresses or scan results in an issue, a pull request or a test. Use made-up names such as `example.com` and test addresses such as `10.0.0.5`.

## Suggest a change

1. For anything larger than a small fix, open an issue first so we can agree on it.
2. Fork the repository and make the change in a new branch.
3. Run the tests (needs Docker):

   ```
   docker build -t domain-search:test .
   docker run --rm --network none --read-only --tmpfs /tmp -e DATA_DIR=/tmp -e DISABLE_SCHEDULER=1 -v "$PWD/tests:/t:ro" --entrypoint python domain-search:test -u /t/test_slow_peers.py
   docker run --rm --network none --read-only --tmpfs /tmp -e DATA_DIR=/tmp -e DISABLE_SCHEDULER=1 -v "$PWD/tests:/t:ro" --entrypoint python domain-search:test -u /t/test_servers_import.py
   ```

4. Open a pull request that says what changed and why.

## Keep it safe

- The app listens on `127.0.0.1` only. Keep it that way.
- Checks only read. Never add one that signs in, submits forms, tests lockouts or tries to exploit anything.
