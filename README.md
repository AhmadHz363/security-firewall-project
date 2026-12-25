# Security Monitoring Lab

A Docker lab that simulates attacks on a web server, blocks or detects them, and shows the results in Kibana. We built it as a university project.

## How it works

1. An **attacker container** sends simulated attacks to a web server.
2. An **iptables firewall** blocks or rate-limits unwanted traffic.
3. **Zeek** inspects the remaining traffic for attack patterns.
4. **Filebeat** sends the firewall and Zeek logs to **Elasticsearch**.
5. **Kibana** displays them for analysis.

## Attack scenarios

| Menu | Attack | Handled by |
| --- | --- | --- |
| 1 | SSH connection to a blocked port | Firewall |
| 2 | HTTP request flood | Firewall (30 new connections per 5 seconds) |
| 3 | ICMP flood | Firewall (20 pings per 3 seconds) |
| 4 | Traffic from a blocked IP | Firewall |
| 6 | Port scan | Zeek |
| 7 | SQL injection | Zeek |
| 8 | Cross-site scripting (XSS) | Zeek |
| 9 | Directory traversal | Zeek |
| 10 | Command injection | Zeek |
| 11 | HTTP flood | Zeek |

Options 5, 12, and 99 run all the firewall attacks, all the Zeek attacks, or everything.

## Run it locally

You need Docker with Docker Compose, about 4 GB of free memory, and ports 8080, 9200, and 5601.

```bash
git clone https://github.com/AhmadHz363/security-firewall-project.git
cd security-firewall-project
./setup.sh --fresh
./check_status.sh
```

| Service | Address |
| --- | --- |
| Web server | `http://localhost:8080` |
| Elasticsearch | `http://localhost:9200` |
| Kibana | `http://localhost:5601` |

Run the attacks from a menu, or all at once:

```bash
./scripts/attack_scenarios.sh
./scripts/attack_scenarios.sh --all
```

## See the results

In Kibana, open **Discover** and look at the `firewall-*` and `zeek-*` indexes. You can also follow the logs directly:

```bash
tail -f logs/firewall.log | jq .
tail -f logs/zeek/notice.log | jq .
```

Example firewall entry:

```json
{
  "action": "block",
  "protocol": "tcp",
  "src_ip": "172.25.0.4",
  "dst_ip": "172.25.0.3",
  "dst_port": 22,
  "reason": "ssh_blocked"
}
```

## Where to change things

| File | Controls |
| --- | --- |
| `target_web/scripts/container_firewall.sh` | Firewall rules and rate limits |
| `zeek/local.zeek` | Detection rules |
| `filebeat/filebeat.yml` | Log collection |
| `docker-compose.yml` | Containers and network |

## Safety

This lab is for learning. Run it only on your own computer: Elasticsearch and Kibana have no login, and the web server container runs with elevated privileges.

## Authors

- [Ahmad Hijazi](https://github.com/AhmadHz363)
- [MohamadSalimFarhat](https://github.com/MohamadSalimFarhat)
