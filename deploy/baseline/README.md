# Baseline: known-vulnerable targets with independent ground truth

`deploy/lab` holds containers written for Babylon, with expectations written by the same people, so a pass there is
partly circular. This baseline is not. It is ten environments from [Vulhub](https://github.com/vulhub/vulhub) (MIT,
pinned at commit `9b90d4276f84`), each one a single documented vulnerability on a pinned version, chosen and written up
by people unrelated to Babylon. `manifest.yaml` lists what each one is documented to have, written before any scan.

| Vulhub environment | What it is | Babylon path it exercises | Port |
|---|---|---|---|
| redis/4-unacc | Redis 4.0.14, no authentication | native probe | 6379 |
| openssh/CVE-2018-15473 | OpenSSH 7.7p1, username enumeration | SSH banner version to CVE | 20022 |
| samba/CVE-2017-7494 | Samba 4.6.3, SambaCry (KEV), guest-writable share | SMB version, guest-share check | 445 |
| mysql/CVE-2012-2122 | MySQL 5.5.23, authentication bypass | database version to CVE | 3306 |
| nginx/CVE-2017-7529 | nginx 1.13.2 caching proxy, range integer overflow | web server version to CVE | 8280 |
| tomcat/CVE-2017-12615 | Tomcat 8.5.19, default servlet writable (PUT) | version to CVE, PUT-method pack check | 8180 |
| activemq/CVE-2023-46604 | ActiveMQ 5.17.3, OpenWire RCE (KEV); JVM debug port published | broker and console, JDWP pack check | 61616, 8161, 5005 |
| grafana/CVE-2021-43798 | Grafana 8.2.6, plugin path traversal (KEV) | Nuclei template, web version | 3000 |
| elasticsearch/CVE-2015-1427 | Elasticsearch 1.4.2, Groovy sandbox bypass, open REST API | API probe, end-of-life, version to CVE | 9200 |
| jenkins/CVE-2018-1000861 | Jenkins 2.138, Stapler RCE (KEV) | web app version to CVE | 8080 |

The containers are not part of `babylon lab up` and nothing starts them automatically. Several images are amd64 only
and run emulated on Apple silicon.

## Run and compare

```sh
babylon lab down                                     # 445, 3306 and 5005 overlap the main lab
docker compose -f deploy/baseline/docker-compose.yml up -d
babylon lab run --manifest deploy/baseline/manifest.yaml
docker compose -f deploy/baseline/docker-compose.yml down
```

`lab run` scans the ports the manifest names and prints, per documented vulnerability, whether Babylon found it and at
what confidence (recall), then every high or critical finding that is neither expected nor forbidden: the candidates for
false positives, to review by hand. The manifest does not gate (`min_recall: 0`): it is a measurement, and a miss is a
detection gap to fix, never a reason to edit the manifest.

Changes from Vulhub: ports bind 127.0.0.1, two host ports moved where they collide inside this file (nginx 8280,
Tomcat 8180; Vulhub uses 8080 for both), and the Samba exploit port 6699 is not published (nothing here runs exploits).
