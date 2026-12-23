"""Offline packaging check; run with the project's development Python environment."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile

ISOLATED_CHECK = """
from pathlib import Path
import sys
root=Path(sys.argv[1]).resolve()
sys.path.insert(0,str(root))
from comet import skills
assert Path(skills.__file__).resolve().is_relative_to(root)
assert skills.BUNDLED_SKILLS_ROOT.resolve()==root/'skills'
# Any attempt to load skill text outside this extracted wheel fails the check.
read_text=Path.read_text
def owned_read(path,*args,**kwargs):
    if path.name=='SKILL.md' and not path.resolve().is_relative_to(root):
        raise AssertionError('External skill access: '+str(path))
    return read_text(path,*args,**kwargs)
Path.read_text=owned_read
assert len(skills.bundle())==14
for stage in skills.STAGE_SKILLS:
    assert 'CONTEXT DATA:' in skills.prompt(stage,{})
from comet.__main__ import main
sys.argv=['comet','prompts','--output-dir',str(root/'prompt-check')]
main()
assert all((root/'prompt-check'/f'{stage}.static.txt').is_file() for stage in skills.STAGE_SKILLS)
print('Verified: installed package loads all skills and builds all prompts in isolation.')
"""


def main():
    repo=Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory(prefix="comet-package-") as tmp:
        root=Path(tmp)
        shutil.copy2(repo/"pyproject.toml",root/"pyproject.toml")
        for name in ("comet","skills"):
            shutil.copytree(repo/name,root/name,ignore=shutil.ignore_patterns("__pycache__","*.pyc"))
        subprocess.run([sys.executable,"-m","pip","wheel","--no-deps","--no-build-isolation",
            "--no-index","--wheel-dir",str(root/"dist"),str(root)],check=True)
        wheel=next((root/"dist").glob("*.whl"))
        with zipfile.ZipFile(wheel) as package:
            originals=list((repo/"skills").glob("*/SKILL.md"))
            assert len(originals)==14
            for original in originals:
                member=original.relative_to(repo).as_posix()
                assert package.read(member)==original.read_bytes(),member
            installed=root/"installed"
            package.extractall(installed)
        print("Verified: all 14 original skill documents are byte-identical inside the wheel.")
        unrelated=root/"unrelated-working-directory";unrelated.mkdir()
        subprocess.run([sys.executable,"-I","-c",ISOLATED_CHECK,str(installed)],cwd=unrelated,check=True)


if __name__=="__main__":main()
