# Active Deception for Web Security

A defensive lab prototype that scores Suricata EVE alerts by client IP and exports an Nginx policy for routing selected traffic to a honeypot. It lets you trace a routing decision back to the alerts that contributed to it.

```text
Suricata EVE alerts → Python risk engine → Risk snapshot → Nginx geo policy
                                                            ├─ Web server
                                                            └─ Honeypot
```

## Run the demo

Python 3.10+ on macOS or Linux. No Python dependencies are required.

```sh
python3 -m unittest -v
python3 demo.py
```

The demo generates three synthetic alert records in a temporary directory. One client receives a score of 10 and stays on the web route. A second client receives a score of 20 and crosses the threshold of 15. The demo checks which addresses are exported, then checks the two local HTTP upstream responses using that decision.

For an integration check through **actual Nginx**, start Docker and run:

```sh
docker pull nginx:1.28-alpine
scripts/verify_nginx.sh
```

The script creates a temporary internal Docker network, generates a policy for one of two test clients, validates Nginx configuration, and checks both upstream responses. It publishes no host ports and cleans up the test containers and network.

## Process an EVE log from your lab

```sh
python3 suricata_risk_engine.py --eve-log /path/to/eve.json --base-dir runtime
python3 nginx_policy.py runtime/risky_ips.json runtime/risky.geo
```

The controller checkpoints the log, deduplicates repeated records, discounts related alerts in a short window, and decays scores over time. The exported include contains validated IP addresses only. A malformed snapshot leaves the previous include intact.

Use [the Nginx example](nginx/deception.conf.example) in the `http` context of a dedicated lab configuration. Point its include and upstreams at your lab's managed paths, allow the Nginx master to read the generated include, and validate with `nginx -t` before reloading that lab instance. Nginx uses the connection's source address in the example. Behind a proxy or shared NAT, multiple clients may have the same observed address.

## Evidence and next steps

The test fixtures confirm scoring, repeat and decay behavior, checkpoint recovery, policy export, and routing. They use generated EVE records, so they do not measure Suricata detection quality or false positive rates in live traffic. Evaluating those rates requires labeled traffic that represents the intended environment.

- [Suricata rules from the original lab](CustomRule.rules)
- [Original lab notes, July 2026](0722update.md)
- [Original project overview](https://github.com/IchBinYusi/ActiveDeception/blob/21d49c4cc268b32b892aa8bb698be7243e5ef049/README.md)
