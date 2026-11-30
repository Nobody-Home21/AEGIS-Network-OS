#!/usr/bin/env python3
"""Bounded, reproducible quantum-inspired annealing for SD-WAN weight suggestions.

Offline recommendation only; never changes Linux routing or security controls.
No claimed quantum speedup. Inputs are externally measured and must be trusted.
"""
import argparse
import json
import math
import random


def optimize(links, seed=29, iterations=300):
    if not 1 <= len(links) <= 8 or not 10 <= iterations <= 10000:
        raise ValueError('1..8 links and 10..10000 iterations required')
    scores = []
    for link in links:
        for field in ('throughput_mbps','latency_ms','jitter_ms','loss_pct','utilization_pct'):
            x = link[field]
            if type(x) not in (int,float) or not math.isfinite(x) or x < 0:
                raise ValueError('invalid measurement '+field)
        if link['loss_pct'] > 100 or link['utilization_pct'] > 100:
            raise ValueError('percent out of range')
        # Capacity is the reward; packet loss, latency and congestion penalize it.
        quality = max(.0001, link['throughput_mbps']) / (
            (1+link['latency_ms']/50) * (1+link['jitter_ms']/20) *
            (1+link['loss_pct']*2) * (1+max(0,link['utilization_pct']-70)/10))
        scores.append(quality)
    total = sum(scores)
    if total == 0: raise ValueError('no usable telemetry')
    target = [s/total for s in scores]
    rng = random.Random(seed)
    # Integer quantization objective plus switching penalty, not physical qubits.
    def objective(weights):
        z=sum(weights)
        return sum((weights[i]/z-target[i])**2 for i in range(len(weights)))
    candidate = [max(1,min(256,round(t*128))) for t in target]
    best = candidate[:]
    best_cost = objective(best)
    for n in range(iterations):
        temperature = max(.00001, .03 * (1-n/iterations)**2)
        changed = candidate[:]
        i = rng.randrange(len(changed))
        changed[i] = max(1,min(256,changed[i]+rng.choice([-8,-4,-1,1,4,8])))
        delta = objective(changed)-objective(candidate)
        if delta <= 0 or rng.random() < math.exp(-min(700,delta/temperature)):
            candidate = changed
        cost=objective(candidate)
        if cost < best_cost: best,best_cost = candidate[:],cost
    gcd = math.gcd(*best)
    return {'weights':[v//gcd for v in best], 'quality_scores':scores,
            'objective':best_cost,'iterations':iterations,
            'note':'Offline suggestion only. Quantum-inspired classical optimization; no quantum advantage.'}


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('measurements',help='JSON array of per-WAN metrics')
    ap.add_argument('--iterations',type=int,default=300)
    args=ap.parse_args()
    with open(args.measurements,encoding='utf-8') as f: links=json.load(f)
    print(json.dumps(optimize(links,iterations=args.iterations),indent=2))


if __name__=='__main__': main()
