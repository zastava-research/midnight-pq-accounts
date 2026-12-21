"""One model at a time. Always compare at the same requested k first."""
import csv
import hashlib
from pathlib import Path
import subprocess as sp
import sys
import tempfile

root=Path(__file__).resolve().parent
s,w,lab,logic,encode=map(lambda x:Path(x).resolve(),sys.argv[1:6])
assert __debug__
out=csv.writer(sys.stdout,lineterminator='\n')
out.writerow('relation,arm,polarity,trial_k,returned_k,assigned,lookup,unusable,instructions,model_ms,headroom,ir_sha256,instance_sha256'.split(','))
def sha(f): return hashlib.sha256(f.read_bytes()).hexdigest()
def measure(tag,arm,ir,pre,k=21,control=True):
    with tempfile.TemporaryDirectory() as t:
        pi=Path(t)/'output.pi'
        sp.run([lab.parent/'paired-lab','instance',ir,pre,pi],check=True)
        if tag=='rotate':
            assert pi.read_bytes()==(w/'main.pi').read_bytes()
        if arm.endswith('+lower'):
            sp.run([lab,'check',ir,pre],check=True,stdout=sp.PIPE)
        engines=[lab,logic] if control else [lab]
        for engine in engines:
            trial=k
            while True:
                result=sp.check_output([engine,'size',ir,str(trial)],text=True).strip().split(',')
                assert result[:2]==['size',str(trial)]
                fit,rows,table,unusable=map(int,result[2:6])
                margin=(1<<trial)-max(rows,table)-unusable
                out.writerow([tag,arm,int(engine==logic),*result[1:],margin,sha(ir),sha(pi)])
                sys.stdout.flush()
                if fit<=trial:
                    assert margin>=0
                    break
                assert trial==21 and fit==22
                trial=fit

for arm,directory,pre,binfile,cache in [
        ('base','base','base-pi','initial','cached65'),
        ('bytes','account','preimages','main','extra65')]:
    image=w/pre/'a-1.bin'
    measure('rotate',arm,w/(binfile+'.bzkir'),image)
    with tempfile.TemporaryDirectory(dir=w) as t:
        base=Path(t)
        shell=w/directory/'managed/zkir/rotate_enc_key_with_mldsa65.zkir'
        lowered=base/shell.name
        sp.run([sys.executable,'-IB',root.parent/'bytepass/lower.py',shell,lowered],check=True,stdout=sys.stderr)
        sp.run([sys.executable,'-IB',root/'compose.py',arm,s/cache/'managed/zkir/verify.zkir.gz',
                lowered,base/'linked.zkir'],check=True,stdout=sys.stderr)
        sp.run([encode,'encode',base/'linked.zkir',base/'linked.bzkir'],check=True)
        measure('rotate',arm+'+lower',base/'linked.bzkir',image)
measure('append','bytes',w/'append.bzkir',w/'preimages/a-3.bin')
measure('activate','account',w/'activation.bzkir',w/'preimages/a-activate.bin',20,False)
measure('verify','base',w/'apple/standalone.bzkir',w/'apple/apple-verify.bin')
measure('certify','base',s/'cached65/managed/zkir/certify.bzkir',w/'apple/apple-certify.bin',20,False)
