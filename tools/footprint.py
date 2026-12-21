"""Read the seven-layer prover log. Keep observed RSS and required payloads separate."""
import argparse
import json
from pathlib import Path
import re


def record(log, tag):
    line, = [line for line in log.splitlines() if line.startswith(tag + ',')]
    return dict(item.split('=',1) for item in line.split(',')[1:] if '=' in item)


def measure(folder):
    log=(folder/'prove.log').read_text()
    setup=record(log,'setup')
    shape=record(log,'vk_layout')
    n=int(shape['n'])
    assert n==int(setup['n'])==2**24
    bases=2*n*int(setup['point_bytes'])
    # Two (usize,usize) arrays and a usize cycle-length array per permutation column.
    perm=n*5*8*int(shape['perm'])
    fixed=n*int(shape['cell_bytes'])*int(shape['fixed'])
    assert (bases,fixed,perm)==(int(setup['bases_bytes']),int(shape['fixed_bytes']),int(shape['copy_bytes']))
    stop=record(log,'stop')
    assert int(stop['minimum_new_bytes'])==fixed+perm
    assert 'stop,preallocation_limit,' in log and 'phase,pk,' not in log
    timer=(folder/'prover.txt').read_text()
    assert 'exit=75' in timer
    peak=int(re.search(r'maxrss_KiB=(\d+)',timer)[1])
    duration=float(re.search(r'parameter_ms=([\d.]+)',log)[1])
    env=(folder/'environment.txt').read_text()
    assert 'x86_64' in env and 'backend=shared k=24' in env
    ceiling=int(re.search(r'max_new_MiB=(\d+)',env)[1])*2**20
    assert ceiling < fixed+perm
    assert not (folder/'slh.proof').exists()
    return dict(status='stopped_before_dense_vk_assembly',k=24,
                parameters_ms=duration,partial_peak_KiB=peak,
                basis_bytes=bases,fixed_bytes=fixed,permutation_bytes=perm,
                additional_payload_bytes=fixed+perm,additional_ceiling_bytes=ceiling,
                simultaneous_payload_GiB=(bases+fixed+perm)/2**30,
                vk_ms=None,pk_ms=None,prove_ms=None,verify_ms=None,proof_bytes=None)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder',type=Path,nargs='?',
                        default=Path(__file__).resolve().parents[1]/'experiments/slh')
    args=parser.parse_args()
    if not __debug__:
        parser.error('enable assertions')
    print(json.dumps(measure(args.folder),indent=2))
