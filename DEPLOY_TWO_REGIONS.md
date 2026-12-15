# Running one key holder in another region

Everything in `results/` so far ran on one laptop, and `results/network_model.json` only models network delay. This is how to measure the real thing: key holder 3 runs on a cloud machine in another region, and everything else stays on the laptop.

You need a small Linux virtual machine with Python 3.11 or later, a public IP address, inbound TCP port 8103 open, and SSH access. Any provider works. Pick a region far enough away to matter, for example Mumbai or Singapore.

## 1. Write the configuration on the laptop

```
python -m demo.run_local --accounts 100000 --remote-holder 3=http://VM_IP:8103 --config-only
```

This writes `demo_state/config.json` with key holder 3 at the VM's address. The file holds demo secrets only.

## 2. Start key holder 3 on the VM

Copy the repository and the config file to the VM, then:

```
pip install -r requirements.txt
MULESIEVE_CONFIG=config.json MULESIEVE_STATE=./state MULESIEVE_BIND=0.0.0.0 \
    python -m services.keyholder --holder 3
```

## 3. Let the VM reach holders 1 and 2

During the key ceremony each holder sends shares directly to the others. The laptop is usually behind a router, so the VM cannot reach it. An SSH reverse tunnel fixes that: on the VM, `127.0.0.1:8101` and `127.0.0.1:8102` then lead to the laptop's holders, which is what the config file says. From the laptop:

```
ssh -N -R 8101:127.0.0.1:8101 -R 8102:127.0.0.1:8102 user@VM_IP
```

Keep it open.

## 4. Start the rest on the laptop and measure

```
python -m demo.run_local --keep --remote-holder 3=http://VM_IP:8103
python -m bench.bench_system
```

`bench_system` measures Bank A with all holders up (it asks holders 1 and 2, both local), and then with holder 2 offline, when every lookup has to use holder 3 across the network. That second number is the real cross-region figure. The Singapore payment firm asks holders 2 and 3, so its lookups also cross the network.

Write down where the laptop and the VM were, and the time of day, next to the result. The laptop's home internet connection is part of what gets measured.
