# OPTIC actor name groups

An interactive graph of threat actor names that security vendors say refer to one group.

**Live page:** https://rubikstwist.github.io/optic-actor-groups/

Each dot is a name that an [OPTIC](https://opticlab.net/) report mentions. A shaded shape holds the names a vendor or a reference catalog (MITRE ATT&CK, MISP) says are one group. Blue lines join groups a vendor calls related, such as a sub-group or the operator of a ransomware brand. Grey lines join names a vendor says are separate. Red shapes mark groups where vendors merge names that ATT&CK or MISP keep apart. Click a group to read the vendor sentence behind each link.

## Data

`data.json` comes from OPTIC's `actor_clusters` and `actor_identity_claims` tables, rebuilt on 21 December 2026. The same tables ship in the public [OPTIC release](https://opticlab.net/). OPTIC records what vendors state, with the quote; it does not make its own attribution calls.

## How it works

One static page, no build step. [sigma.js](https://www.sigmajs.org/) draws the graph with WebGL. Each name's position is stored in `data.json`, so the page opens on a finished, still layout. The positions come from [graphology](https://graphology.github.io/)'s ForceAtlas2 layout (LinLog mode) followed by a pass that pushes overlapping groups apart; the "Animate layout" button runs that again live. The page needs WebGL; without it, it points to the table of groups below the graph.

To run it locally: `python3 -m http.server` in this folder, then open http://localhost:8000/.
