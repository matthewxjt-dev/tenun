# The hub: many agents, one repository

When many agents push to one Git branch, one push gets in and the rest are refused. Each refused agent has to update and try again. The hub takes changes from every agent, puts them in order and combines them, so nobody starts over because someone else was first. Git gets one normal commit when you export.

Agents use `tenun commit` and `tenun push` instead of `git commit` and `git push`. The hub runs on any machine your agents can reach, including your own.

## Try it

Install both programs:

```sh
cargo install --locked --git https://github.com/matthewxjt-dev/tenun tenun-cli tenun-hub
```

Make a small Git repository to play with:

```sh
mkdir -p ~/tenun-demo/app && cd ~/tenun-demo/app && git init -q -b main
printf 'def charge(amount):\n    return amount\n' > billing.py
printf 'def routes():\n    return []\n' > api.py
git add . && git commit -q -m "Start"
```

Start a hub and create a repository on it:

```sh
cd ~/tenun-demo
ADMIN=$(tenun-hub token create --data hub --label admin --admin --all | tail -1)
tenun-hub --data hub --auth --listen 127.0.0.1:7979 &
sleep 1
curl -fsS -H "Authorization: Bearer $ADMIN" -H 'content-type: application/json' \
  -d '{"name":"demo/app"}' http://127.0.0.1:7979/api/repos
```

Bring in the Git repository:

```sh
mkdir main && cd main
tenun init && tenun remote add origin http://127.0.0.1:7979 demo/app --token "$ADMIN"
tenun git import ../app --branch main && tenun push && cd ..
```

Give each agent its own folder, key and token:

```sh
for a in agent-a agent-b; do
  mkdir $a && cd $a && tenun init
  T=$(tenun-hub token create --data ../hub --label $a --repo demo/app --write --key "$(tenun whoami 2>/dev/null)" | tail -1)
  sleep 1
  tenun remote add origin http://127.0.0.1:7979 demo/app --token "$T"
  tenun pull && cd ..
done
```

Both agents change something and push. Neither has to pull first:

```sh
printf 'def charge(amount):\n    return round(amount, 2)\n' > agent-a/billing.py
printf 'def routes():\n    return ["/health"]\n' > agent-b/api.py
tenun -C agent-a commit -m "Round charges" && tenun -C agent-a push
tenun -C agent-b commit -m "Add health route" && tenun -C agent-b push
```

Write the combined result to a Git branch:

```sh
cd main && tenun pull
git -C ../app branch tenun/agents main
tenun git export ../app --branch tenun/agents
git -C ../app diff main tenun/agents
```

If two agents change the same function, `tenun conflicts` shows both versions and `tenun resolve` picks or merges them.

## The measurement

`scripts/bench-agents.py` starts every agent at once. Each agent makes five commits in its own folder, so nothing conflicts, and the script checks that every edit landed. Results on an Apple M4 laptop that was busy with other work:

| Agents | Commits | Git pushes | Tenun pushes |
|---|---|---|---|
| 1 | 5 | 5 | 5 |
| 5 | 25 | 65 | 25 |
| 10 | 50 | 230 | 50 |
| 20 | 100 | 819–842 | 100 |
| 100 | 500 | not run | 500 |

At 20 agents, plain Git took about 23 seconds. Tenun took 0.7 to 7 seconds, depending on how busy the laptop was.

This is close to Git's worst case: every agent pushes to one branch and retries at once. Waiting between tries, or giving each agent its own branch and merging later, lowers Git's number. The files are small and the hub is on the same machine.

```sh
cargo build --release -p tenun-cli -p tenun-hub
python3 scripts/bench-agents.py --agents 1,5,10,20
```

## Limits

- **Keep it on your own machine or a private network.** The hub speaks plain HTTP and hasn't had an independent security audit. Always use `--auth`. If other machines connect, put a TLS proxy in front.
- **Not for large media.** Every command loads the whole history. On a 266 MB project with images and video, a one-file commit took about 0.3 seconds and 0.7 GB of memory. On 3,000 small code files it took 0.03 seconds.
- **History only grows.** There is no pruning yet.
- **One hub process owns its data folder.** Back that folder up. It holds your code unencrypted, and the hub's key.
- **Writes are limited per token** (20 a second, bursts of 100). Give each agent its own token.
- **The [plain-Git permissions](HOW_IT_WORKS.md) don't apply here.** The hub has its own grants (`tenun grant`), which are off until you set root keys.
- **Pasted keys are stopped on the agent's side only.** `tenun commit` refuses common API keys and private keys, but the hub doesn't check for them, and it doesn't lock AI tool settings files the way `tenun verify` does. Review the exported commit.
- **There's no web page.** The hub is an API that the `tenun` command talks to.
