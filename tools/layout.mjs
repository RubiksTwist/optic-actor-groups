// Adds x and y to every group in data.json: a force layout in which related groups pull together.
// The page fits these positions to the window. Run: npm install, then node layout.mjs ../data.json
import fs from "node:fs";
import Graph from "graphology";
import forceAtlas2 from "graphology-layout-forceatlas2";

const path = process.argv[2], data = JSON.parse(fs.readFileSync(path));
let seed = 7;
const random = () => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed / 2147483648; };

const size = data.groups.map((_, i) => data.nodes.filter(n => n[1] === i).length);
const graph = new Graph({type: "undirected"});
data.groups.forEach((_, i) => { const a = random() * 2 * Math.PI, r = 100 * Math.sqrt(random()); graph.addNode(i, {x: Math.cos(a) * r, y: Math.sin(a) * r, size: 4 + size[i]}); });
for (const [s, t, kind] of data.links) {
  const a = data.nodes[s][1], b = data.nodes[t][1];
  if (kind !== "related" || a === b) continue;   // "not linked" must not pull two groups together
  if (graph.hasEdge(a, b)) graph.updateEdgeAttribute(a, b, "weight", w => w + 1); else graph.addEdge(a, b, {weight: 1});
}
forceAtlas2.assign(graph, {iterations: 3000, getEdgeWeight: "weight", settings: {linLogMode: true, gravity: 1, scalingRatio: 8, slowDown: 4, edgeWeightInfluence: 1}});
const mid = axis => data.groups.reduce((sum, _, i) => sum + graph.getNodeAttribute(i, axis), 0) / data.groups.length;
const cx = mid("x"), cy = mid("y");
data.groups.forEach((g, i) => { g.x = Math.round((graph.getNodeAttribute(i, "x") - cx) * 10) / 10; g.y = Math.round((graph.getNodeAttribute(i, "y") - cy) * 10) / 10; });
fs.writeFileSync(path, JSON.stringify(data));
console.log("placed", data.groups.length, "groups");
