"""Paired observations only. Refuse mismatched timing schedules and public statements."""
import csv
from pathlib import Path
import sys
assert __debug__
root=Path(__file__).resolve().parent
with (root/'metrics.csv').open() as f:
    data={r['run']: r for r in csv.DictReader(f)}

def measurements(name):
    row=data[name]
    assert row['runner']=='paired-lab'
    folder=root/'receipts'/name
    environment=(folder/'environment.txt').read_text().splitlines()
    info={k:v for line in (environment[2],environment[-1])
          for k,v in (pair.split('=') for pair in line.split())}
    assert info==dict(k=row['k'],backend=row['backend'],arm=row['ir'],runner=row['runner'],rayon='3')
    common=[environment[1],environment[3],environment[4],environment[6]]
    timing=dict(pair.split('=') for pair in (folder/'prover.txt').read_text().split())
    assert timing['exit']=='0' and int(row['maxrss_B'])==1024*int(timing['maxrss_KiB'])
    assert float(timing['wall_s'])>=sum(float(row[k]) for k in ('setup_ms','vk_ms','pk_ms','prove_ms'))/1000
    return (common,(folder/'w8.pi').read_bytes()),{
        'assigned':int(row['assigned']), 'table':int(row['table']),
        'domain':2**int(row['k']), 'prove_s':round(float(row['prove_ms'])/1000,6),
        'prover_wall_s':float(timing['wall_s']),
        'prover_cpu_s':round(float(timing['user_s'])+float(timing['sys_s']),2),
        **{k:int(row[k]) for k in ['maxrss_B','pk_B','vk_B','proof_B','instance_B']}}

first,second='linux-original','linux-shared'
assert data[first]['ir']==data[second]['ir']=='B'
assert data[first]['backend']=='original' and data[second]['backend']=='shared'
condition,a=measurements(first)
control,b=measurements(second)
assert condition==control
if __name__ == '__main__':
    out=csv.writer(sys.stdout,lineterminator='\n')
    out.writerow(['metric','B_original','B_shared','decrease_percent'])
    for key in a:
        out.writerow([key,a[key],b[key],f'{100*(a[key]-b[key])/a[key]:.3f}'])
