import subprocess as sp, tempfile, pathlib, sys, shutil
guard=pathlib.Path(sys.argv[1]).resolve()
repo=pathlib.Path(tempfile.mkdtemp(prefix="git-guard-test-"))
def git(*args): 
    r=sp.run(["git",*args],cwd=repo,stdout=sp.PIPE,stderr=sp.PIPE,check=True);return r.stdout.decode().strip()
def guard_run(mode,input=""):
    return sp.run([sys.executable,"-I","-B",str(guard),mode],cwd=repo,input=input,text=True,capture_output=True)
def check(label,passed):
    assert passed,label
    print("PASS",label)
def put(path,data):
    p=repo/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(data,encoding="utf-8");git("add","-f","--",path)
def clear(path):
    git("reset","--",path);(repo/path).unlink()
try:
    git("init","-q");git("config","user.name","Synthetic QA");git("config","user.email","synthetic@example.test");git("config","commit.gpgsign","false")
    put("README.md","synthetic test")
    check("ordinary staged file",guard_run("staged").returncode==0)
    git("commit","-qm","synthetic baseline");base=git("rev-parse","HEAD")
    for path in [".env","nested/.env.production","private.pem","nested/id_ed25519","credentials.json","private.db"]:
        put(path,"SYNTHETIC_TEST_VALUE")
        r=guard_run("staged")
        check("blocked filename "+path,r.returncode==1 and "SYNTHETIC_TEST_VALUE" not in r.stderr)
        clear(path)
    put(".env.example","API_KEY=\nSERVER=REPLACE_ME\n");check("empty template",guard_run("staged").returncode==0);clear(".env.example")
    put(".env.example","API_KEY=synthetic-non-placeholder");check("unsafe template",guard_run("staged").returncode==1);clear(".env.example")
    fake="gh"+"p_"+"X"*36
    put("ordinary.txt",fake);r=guard_run("staged");check("masked fake provider credential",r.returncode==1 and fake not in r.stderr)
    git("commit","-qm","synthetic exception to test push history");git("rm","ordinary.txt");git("commit","-qm","remove test fixture")
    head=git("rev-parse","HEAD");line=f"refs/heads/main {head} refs/heads/main {base}\n"
    r=guard_run("push",line);check("pre-push rejects deleted-in-later-commit test secret",r.returncode==1 and fake not in r.stderr)
    check("malformed push fails closed",guard_run("push","malformed\n").returncode==1)
    clean=f"refs/heads/main {base} refs/heads/main {'0'*40}\n"
    check("clean new branch history",guard_run("push",clean).returncode==0)
finally:
    # Windows Git object files may be read-only. The test uses only a disposable temp repository.
    shutil.rmtree(repo, ignore_errors=True)
