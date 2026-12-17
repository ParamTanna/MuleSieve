# Running one key holder in another region

Everything in `results/` ran on one laptop, and `results/network_model.json` only models network delay. This is how to measure the real thing: key holder 3 runs on a cloud machine in an Indian region, and everything else stays on the laptop. It takes about an hour, most of it creating the machine.

**Before you start:** laptop plugged in (on battery it runs at half speed), on a steady internet connection, Python 3.11 or later, and this repository cloned with `pip install -r requirements.txt` done.

## 0. Create the cloud machine

Any provider works. The notes below mention Azure where a setting has a provider-specific name.

- Create a virtual machine: Ubuntu 24.04, a small size such as B2s_v2, region **Central India** (Pune) or **South India** (Chennai). If the subscription has no quota for one size in that region, pick another small size (on 17 Dec 2026 a student subscription had no D-series quota in Central India; B2s_v2 worked).
- Authentication: SSH key (Azure can create one; keep the `.pem` file).
- Networking: allow inbound **SSH (22)**. After it is created, add an inbound rule for **TCP 8103** (Networking, Add inbound port rule).
- Note the public IP address. Below it is `VM_IP`, and the user name is `USER`.

Delete the machine when you are done, or it keeps using credit.

## 1. Write the configuration on the laptop

```
python -m demo.run_local --accounts 20000 --remote-holder 3=http://VM_IP:8103 --config-only
```

This writes `demo_state/config.json` with key holder 3 at the VM's address. It **deletes any existing `demo_state` folder first**, so do not run it in a folder holding a build you want to keep. The file holds demo secrets only. 20,000 accounts keeps the first build short, because part of it now crosses the internet.

This step also creates the list builder's signing key inside `demo_state`. If you delete `demo_state` later, run this step again and copy the new `config.json` to the VM; otherwise the VM's holder and the laptop disagree.

## 2. Start key holder 3 on the VM

```
ssh -i key.pem USER@VM_IP
sudo apt update && sudo apt install -y python3-venv git
git clone https://github.com/ParamTanna/MuleSieve && cd MuleSieve
python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
```

From the laptop, copy the config across (in a second terminal):

```
scp -i key.pem demo_state/config.json USER@VM_IP:~/MuleSieve/config.json
```

Back on the VM:

```
MULESIEVE_CONFIG=config.json MULESIEVE_STATE=./state MULESIEVE_BIND=0.0.0.0 \
    python -m services.keyholder --holder 3
```

Leave it running.

## 3. Let the VM reach holders 1 and 2

During the key ceremony each holder sends shares directly to the others. The laptop is behind a router, so the VM cannot reach it. An SSH reverse tunnel fixes that: on the VM, `127.0.0.1:8101` and `127.0.0.1:8102` then lead to the laptop's holders, which is what the config file says. From the laptop, in a third terminal:

```
ssh -i key.pem -N -o ServerAliveInterval=15 -o ExitOnForwardFailure=yes -R 8101:127.0.0.1:8101 -R 8102:127.0.0.1:8102 USER@VM_IP
```

Keep it open. It must stay up for the whole key ceremony and first build; after that the benchmark does not use it.

If the connection is flaky (home Wi-Fi can reset SSH sessions every few minutes), the ceremony fails with "All connection attempts failed" at holder 3. Then stop every MuleSieve program on the laptop (a leftover copy of holder 1 or 2 keeps its port with an old key share) and redo it from step 1: a new config copied to the VM, holder 3 restarted with an empty `./state`, the tunnel, then step 4. This is what worked on 17 Dec 2026.

## 4. Start the rest on the laptop and measure

In a fourth terminal:

```
python -m demo.run_local --keep --remote-holder 3=http://VM_IP:8103
```

Wait for `Running:`. Then, in a fifth terminal:

```
python -m bench.bench_system --out two_region_measured.json --no-load --where "laptop on <city, network>; holder 3 in Azure <region>"
python -m bench.ping_holder http://VM_IP:8103
```

The first command gives two numbers:

1. **All holders up.** Bank A asks holders 1 and 2, both on the laptop. This is the local baseline.
2. **Holder 2 offline.** Every lookup now has to use holder 3 across the internet. **This is the real cross-region figure.**

`--no-load` skips the load test: across a home connection it would measure the connection, not the system. The second command measures the plain round trip to the VM, so the screening time can be split into network and work.

## 5. What to record

- `results/two_region_measured.json` and `results/ping_holder.json`.
- Where the laptop was (city, Wi-Fi or mobile hotspot), the VM region and size, and the time of day. The laptop's home connection is part of what gets measured; a bank's data centre would be much closer to the holders than a home connection is.

Then delete the VM.
