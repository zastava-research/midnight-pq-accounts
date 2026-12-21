"""Additional pinned measurements. Interrupt 87 after IR emission if requested."""
import json, runpy, subprocess, sys
from pathlib import Path
here = Path(__file__).resolve().parent
src,tools,driver,lab,work = map(lambda x:Path(x).resolve(),sys.argv[1:6])
suite = sys.argv[6]
assert suite in ('65','87') and not work.exists()
sys.path.insert(0,str(src))
import benchmark as b
import measure
work.mkdir()
record = runpy.run_path(str(here/'record.py'))['record']

class Done(Exception):
    pass

def fixed(_, file):
    # Keep upstream JS/WASM and certification, changing only model scheduling.
    if file.name=='verify.zkir':
        obj=record(work)
        print(json.dumps(obj,indent=2),flush=True)
        if suite=='87':
            raise Done
    k = 21 if file.name=='verify.zkir' else 20
    subprocess.run([lab,'encode',file,file.with_suffix('.bzkir')],check=True)
    s=subprocess.check_output([lab,'size',file.with_suffix('.bzkir'),str(k)],text=True)
    print(s.strip(),flush=True)
    sample=s.strip().split(',')
    assert sample[0]=='size' and int(sample[2])==k
    return k,int(sample[3])
measure.measure_ir=fixed
try:
    result=b.measure(work,b.select_toolchain(tools),int(suite),
                    json.loads((src/f'apple-{suite}.json').read_bytes()),
                    json.loads((src/f'other-key-{suite}.json').read_bytes()),
                    certified_cache=True,minocrab=driver)
except Done:
    print('Stopped at IR census by design. No model or WASM assertions for this run.')
else:
    print(json.dumps(result,indent=2))
