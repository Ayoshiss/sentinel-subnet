# Sentinel Chat box

A private AI agent on its own sealed machine. One person, one machine.

You open the address, press Start, and your browser makes a key. That key is the only way in. We never see it, and there is no e-mail, name or password to give.

## What your browser checks first

Before you can type anything, the page asks the machine's Intel chip for a proof and checks it in your browser:

1. **Real Intel chip.** Intel signed the proof, and the chip's security is up to date.
2. **Locked memory.** The chip keeps the machine's memory away from the company that runs it.
3. **Our system and nothing else.** The machine started exactly the system listed in [`measurements-box.json`](../measurements-box.json).
4. **Made just now.** The proof answers a random number your browser made a moment ago.
5. **Yours.** The chip signed whose box it is, and which https key it holds.

You can look at the same checks later: in the chat, press New chat and click the chip above the message box.

## Check a box without our page

```bash
pip install -r requirements.txt
python box/check_box.py <address>
```

It takes the https key off the wire itself and trusts neither the box nor us.

## Build it yourself

On Ubuntu 24.04:

```bash
sudo bash box/prepare.sh
sudo bash box/image/build.sh real
```

The last lines print the fingerprint. It must be the one in `measurements-box.json`. Every part that is downloaded is pinned, and our signature does not change the fingerprint.

## What is inside

| Part | What it does |
|---|---|
| `image/mkosi.conf` | The system: Ubuntu packages from one dated snapshot, read-only, no login of any kind |
| `image/box/` | Our changes to [bb](https://github.com/get-bb/bb), the chat screen, and the instructions for [Pi](https://github.com/earendil-works/pi), the agent. Both are open source (MIT) |
| `image/ai/` | The way to the AI. It checks the Intel proof of every AI machine itself and encrypts your words to that machine |
| `image/mkosi.extra/usr/lib/sentinel-box/door.mjs` | The only way in: https, and only for the owner's key |
| `image/mkosi.extra/usr/lib/sentinel-box/proof.py` | Asks the chip for the proof |
| `image/mkosi.extra/usr/lib/sentinel-box/away.mjs` | The agent's only way to the internet, through Tor |
| `image/mkosi.extra/usr/lib/sentinel-box/ours/` | Copies of this repository's `sentinel/` |

Two outside parts are in here as files: [dcap-qvl](https://github.com/Phala-Network/dcap-qvl) 0.7.0 by Phala Network, which checks Intel's proofs, and the typeface [Inter](https://github.com/rsms/inter). Their licences are in `licenses/`.

Your files and chats live in the machine's memory only. Burn deletes them, and a restart leaves an empty box.

## What it does not show

- It rests on Intel's chip and Intel's signature.
- Whoever runs the machine can switch it off, and can see that it is used, when, and how much.
- The AI machines prove their Intel chip to the box. The graphics cards' own proof is not checked yet.
- Through Tor, websites don't see where the agent is. They can still read what it types into them.
