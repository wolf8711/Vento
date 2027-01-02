import pathlib, subprocess, sys, tempfile, zipfile
original, candidate, abi, evidence = sys.argv[1:]
def inspect(path, temp, label):
    with zipfile.ZipFile(path) as aar:
        assert aar.testzip() is None
        libraries = sorted(n for n in aar.namelist() if n.startswith('jni/') and n.endswith('/libbox.so'))
        assert f'jni/{abi}/libbox.so' in libraries
        if label == 'candidate':
            assert libraries == [f'jni/{abi}/libbox.so'], libraries
        jar=pathlib.Path(temp)/f'{label}.jar'
        jar.write_bytes(aar.read('classes.jar'))
    with zipfile.ZipFile(jar) as z:
        classes = sorted(n[:-6].replace('/', '.') for n in z.namelist()
                         if n.endswith('.class') and n.startswith(('io/nekohasekai/','go/')))
    assert any('Libbox' in n for n in classes), classes
    output=subprocess.check_output(['javap','-public','-classpath',str(jar),*classes],text=True)
    return classes,output
with tempfile.TemporaryDirectory() as temp:
    orig, old=inspect(original,temp,'original')
    cand, new=inspect(candidate,temp,'candidate')
    e=pathlib.Path(evidence)
    (e/'original-api.txt').write_text(old)
    (e/'candidate-api.txt').write_text(new)
    assert orig==cand, (set(orig)-set(cand),set(cand)-set(orig))
    assert old==new, 'Public Java API differs; compare archived text before deciding compatibility'
    print(f'LIBBOX_PUBLIC_API_EQUAL classes={len(orig)} abi={abi}')
