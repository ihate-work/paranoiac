"""Unit tests for the single-file `paranoiac` (stdlib unittest; no installs).

    python3 -m unittest discover -s workload-agent/tests
"""
import argparse
import importlib.machinery
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

BIN = Path(__file__).resolve().parent.parent / "paranoiac"


def load():
    loader = importlib.machinery.SourceFileLoader("paranoiac_under_test", str(BIN))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = mod
    loader.exec_module(mod)
    return mod


P = load()


class Tmp(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)
        env = mock.patch.dict(os.environ, {"PARANOIAC_HOME": str(self.tmp / "home")})
        env.start()
        self.addCleanup(env.stop)
        for k in ("PARANOIAC_PSK", "PARANOIAC_CONSUMER_ID", "PARANOIAC_WORKER_URL", "PARANOIAC_NO_CACHE"):
            os.environ.pop(k, None)


class Crypto(unittest.TestCase):
    def test_b64url_roundtrip(self):
        for n in range(0, 40):
            b = os.urandom(n)
            self.assertEqual(P.b64url_dec(P.b64url(b)), b)
        self.assertNotIn("=", P.b64url(b"\xff\xfe"))

    def test_hkdf_rfc5869_case3_empty_salt(self):  # RFC 5869 A.3 (first 32 bytes of OKM)
        ikm = bytes.fromhex("0b" * 22)
        prk = bytes.fromhex("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04")
        import hmac, hashlib
        self.assertEqual(hmac.new(b"\0" * 32, ikm, hashlib.sha256).digest(), prk)
        self.assertEqual(
            hmac.new(prk, b"\x01", hashlib.sha256).digest().hex(),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d",
        )

    def test_hkdf_matches_openssl(self):
        key, info = os.urandom(32), "paranoiac/v1/request-hmac"
        out = subprocess.run(
            ["openssl", "kdf", "-keylen", "32", "-kdfopt", "digest:SHA2-256", "-kdfopt", f"hexkey:{key.hex()}",
             "-kdfopt", "hexsalt:", "-kdfopt", f"hexinfo:{info.encode().hex()}", "-binary", "HKDF"],
            capture_output=True, check=True).stdout
        self.assertEqual(P.hkdf(key, info), out)

    def test_aes_matches_openssl_for_many_lengths(self):
        for n in (1, 15, 16, 17, 31, 32, 200):
            k, iv, pt = os.urandom(32), os.urandom(16), os.urandom(n)
            ct = subprocess.run(["openssl", "enc", "-aes-256-cbc", "-nosalt", "-K", k.hex(), "-iv", iv.hex()],
                                input=pt, capture_output=True, check=True).stdout
            self.assertEqual(P.aes256_cbc_decrypt(k, iv, ct), pt)

    def test_aes_fips197_vector(self):  # FIPS-197 C.3, via CBC with a zero IV: decrypt ECB block
        key = bytes(range(32))
        ct = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")
        self.assertEqual(P._decrypt_block(P._expand_key(key), ct), bytes.fromhex("00112233445566778899aabbccddeeff"))

    def test_aes_rejects_bad_input_and_padding(self):
        k, iv = os.urandom(32), os.urandom(16)
        with self.assertRaises(ValueError):
            P.aes256_cbc_decrypt(k, iv, b"short")
        with self.assertRaises(ValueError):
            P.aes256_cbc_decrypt(k, iv, os.urandom(16))  # random block: padding is (almost surely) invalid

    def test_x25519_agreement_and_fingerprint(self):
        a, ap = P.x25519_keypair()
        b, bp = P.x25519_keypair()
        self.assertEqual(P.x25519_derive(a, bp), P.x25519_derive(b, ap))
        self.assertRegex(P.fingerprint(ap), r"^[0-9a-f]{4}(-[0-9a-f]{4}){3}$")

    def test_openssl_never_gets_secrets_on_argv(self):
        seen = []
        real = subprocess.run
        def spy(argv, *a, **kw):
            seen.append(list(argv))
            return real(argv, *a, **kw)
        with mock.patch.object(subprocess, "run", spy):
            a, _ = P.x25519_keypair()
            _, bp = P.x25519_keypair()
            P.x25519_derive(a, bp)
        flat = " ".join(" ".join(x) for x in seen)
        self.assertNotIn("BEGIN", flat)
        self.assertIn("/dev/fd/", flat)


class Remotes(Tmp):
    def test_parse_remote_forms(self):
        for url in ("https://github.com/acme/widgets.git", "git@github.com:acme/widgets.git",
                    "ssh://git@github.com/acme/widgets", "https://github.com/acme/widgets/"):
            self.assertEqual(P.parse_remote(url), ("github.com", "acme", "widgets"), url)
        self.assertIsNone(P.parse_remote("not a url"))

    def test_current_repo_env_then_origin(self):
        repo = self.tmp / "r"
        repo.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        subprocess.run(["git", "remote", "add", "origin", "git@github.com:o/r.git"], cwd=repo, check=True)
        here = os.getcwd()
        os.chdir(repo)
        try:
            with mock.patch.dict(os.environ, {"GH_REPO": "ignored/repo"}):  # gh's own knobs mean nothing here
                os.environ.pop("PARANOIAC_REPO", None)
                self.assertEqual(P.current_repo(), ("github.com", "o", "r"))
                os.environ["PARANOIAC_REPO"] = "a/b"
                self.assertEqual(P.current_repo(), ("github.com", "a", "b"))
                os.environ["PARANOIAC_REPO"] = "ghe.example/o/r"
                self.assertEqual(P.current_repo(), ("ghe.example", "o", "r"))
                os.environ["PARANOIAC_REPO"] = "nonsense"
                with self.assertRaises(P.Die):
                    P.current_repo()
        finally:
            os.chdir(here)


class Identity(Tmp):
    def test_not_enrolled_points_at_register(self):
        with self.assertRaisesRegex(P.Die, "not enrolled.*paranoiac register"):
            P.load_identity()

    def test_v1_identity_is_refused(self):
        (self.tmp / "home").mkdir()
        (self.tmp / "home" / "identity.json").write_text(json.dumps({"consumerId": "c_x", "psk": "AA", "relay": "http://r"}))
        with self.assertRaisesRegex(P.Die, "old cmiw client"):
            P.load_identity()

    def test_env_overrides(self):
        with mock.patch.dict(os.environ, {"PARANOIAC_CONSUMER_ID": "c_1", "PARANOIAC_PSK": P.b64url(b"k" * 32), "PARANOIAC_WORKER_URL": "http://r/"}):
            i = P.load_identity()
        self.assertEqual((i.consumer_id, i.relay, i.from_env), ("c_1", "http://r", True))

    def test_write_private_is_0600(self):
        p = self.tmp / "d" / "f"
        P.write_private(p, "x")
        self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)


class Cache(Tmp):
    def iso(self, secs):
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + secs))

    def test_hit_until_margin_and_pruning(self):
        P.cache_put("k1", "tok-long", self.iso(3600))
        P.cache_put("k2", "tok-soon", self.iso(60))   # inside the 5 min margin
        P.cache_put("k3", "tok-dead", self.iso(-5))
        self.assertEqual(P.cache_get("k1")["token"], "tok-long")
        self.assertIsNone(P.cache_get("k2"))
        self.assertIsNone(P.cache_get("k3"))
        self.assertEqual(stat.S_IMODE((self.tmp / "home" / "tokens.json").stat().st_mode), 0o600)

    def test_disabled(self):
        with mock.patch.dict(os.environ, {"PARANOIAC_NO_CACHE": "1"}):
            P.cache_put("k", "t", self.iso(3600))
            self.assertIsNone(P.cache_get("k"))

    def test_key_separates_consumer_repo_perms(self):
        i = P.Identity("c_1", b"x" * 32, "http://r")
        j = P.Identity("c_2", b"x" * 32, "http://r")
        k = lambda ident, repo, perms: P._cache_key(ident, "github-app", "github.com", "o", repo, perms)
        self.assertEqual(k(i, "R", {"contents": "write"}), k(i, "r", {"contents": "write"}))
        self.assertNotEqual(k(i, "r", {"contents": "write"}), k(j, "r", {"contents": "write"}))
        self.assertNotEqual(k(i, "r", {"contents": "write"}), k(i, "r", {"contents": "read"}))


class Install(Tmp):
    def run_install(self, dest, overwrite=False):
        return P.cmd_install(argparse.Namespace(dest=str(dest), overwrite=overwrite))

    def test_fresh_install_then_identical_is_noop(self):
        d = self.tmp / "bin"
        self.run_install(d)
        t = d / "paranoiac"
        self.assertEqual(t.read_bytes(), BIN.read_bytes())
        self.assertTrue(os.access(t, os.X_OK))
        before = t.stat().st_mtime_ns
        self.run_install(d)
        self.assertEqual(t.stat().st_mtime_ns, before)
        self.assertEqual(list(d.glob("paranoiac.*")), [])

    def test_upgrade_renames_old_and_removes_exec(self):
        d = self.tmp / "bin"
        d.mkdir()
        old = d / "paranoiac"
        old.write_text('#!/bin/sh\n# paranoiac-meta: {"name":"paranoiac","version":"0.0.9"}\n# local edit\n')
        old.chmod(0o755)
        self.run_install(d)
        kept = list(d.glob("paranoiac.0.0.9+*"))
        self.assertEqual(len(kept), 1)
        self.assertIn("local edit", kept[0].read_text())  # nothing is lost
        self.assertFalse(os.access(kept[0], os.X_OK))
        self.assertEqual((d / "paranoiac").read_bytes(), BIN.read_bytes())

    def test_unknown_bin_needs_overwrite_and_is_still_kept(self):
        d = self.tmp / "bin"
        d.mkdir()
        (d / "paranoiac").write_text("#!/bin/sh\necho mine\n")
        with self.assertRaisesRegex(P.Die, "not a recognisable"):
            self.run_install(d)
        self.assertEqual((d / "paranoiac").read_text(), "#!/bin/sh\necho mine\n")
        self.run_install(d, overwrite=True)
        self.assertEqual(len(list(d.glob("paranoiac.unknown+*"))), 1)

    def test_dangling_symlink_replaced_foreign_symlink_not(self):
        d = self.tmp / "bin"
        d.mkdir()
        (d / "paranoiac").symlink_to("paranoiac-gone")
        self.run_install(d)
        self.assertFalse((d / "paranoiac").is_symlink())
        d2 = self.tmp / "bin2"
        d2.mkdir()
        other = self.tmp / "something"
        other.write_text("x")
        (d2 / "paranoiac").symlink_to(other)
        with self.assertRaisesRegex(P.Die, "symlink to something else"):
            self.run_install(d2)

    def test_meta_is_extracted_without_executing(self):
        self.assertEqual(P.read_meta(BIN)["version"], P.VERSION)
        junk = self.tmp / "x"
        junk.write_text("print('boom')\n")
        self.assertIsNone(P.read_meta(junk))


class Aliases(Tmp):
    def alias(self, d, **kw):
        return P.cmd_alias(argparse.Namespace(dest=str(d), install=kw.get("install"), install_all=kw.get("all", False)))

    def test_install_all_makes_symlinks_and_never_clobbers(self):
        d = self.tmp / "bin"
        d.mkdir()
        (d / "gh").write_text("#!/bin/sh\necho real gh\n")  # a real file in the way
        with mock.patch("sys.stdout"):
            self.alias(d, all=True)
        self.assertTrue((d / "paranoiac-git-cred").is_symlink())
        self.assertEqual(os.readlink(d / "paranoiac-git-cred"), "paranoiac")
        self.assertFalse((d / "gh").is_symlink())
        self.assertIn("real gh", (d / "gh").read_text())

    def test_unknown_alias(self):
        with self.assertRaisesRegex(P.Die, "unknown alias"):
            self.alias(self.tmp, install="tofu")

    def test_listing_alone_changes_nothing(self):
        d = self.tmp / "bin"
        d.mkdir()
        with mock.patch("sys.stdout"):
            self.alias(d)
        self.assertEqual(list(d.iterdir()), [])


class GitSetup(Tmp):
    """`alias` prints (never runs) the git side; it spots an insteadOf that hides the helper."""

    def git(self, cwd, *args, env=None):
        subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, env={**os.environ, **(env or {})})

    def output(self, cwd, genv):
        out = subprocess.run([sys.executable, "-I", str(BIN), "alias", "--dest", str(self.tmp / "bin")],
                             cwd=cwd, capture_output=True, text=True, env={**os.environ, **genv})
        self.assertEqual(out.returncode, 0, out.stderr)
        return out.stdout

    def test_local_and_global_commands_and_block(self):
        glob = self.tmp / "gitconfig"
        glob.write_text("")
        out = self.output(self.tmp, {"GIT_CONFIG_GLOBAL": str(glob), "HOME": str(self.tmp)})
        self.assertIn("THIS repo only", out)
        self.assertIn("git config --local credential.https://github.com.useHttpPath true", out)
        self.assertIn("git config --global credential.https://github.com.useHttpPath true", out)
        self.assertIn("--add credential.https://github.com.helper", out)
        self.assertIn('[credential "https://github.com"]', out)
        self.assertIn("helper = !", out)
        self.assertNotIn("insteadOf", out)  # nothing rewritten: no warning
        self.assertEqual(glob.read_text(), "")  # printed, never run

    def test_insteadof_rewrite_is_flagged_with_the_fix(self):
        repo = self.tmp / "repo"
        repo.mkdir()
        glob = self.tmp / "gitconfig"
        glob.write_text('[url "ssh://git@github.com/acme"]\n\tinsteadOf = https://github.com/acme\n')
        env = {"GIT_CONFIG_GLOBAL": str(glob), "HOME": str(self.tmp)}
        self.git(repo, "init", "-q", env=env)
        self.git(repo, "remote", "add", "origin", "https://github.com/acme/widgets.git", env=env)
        out = self.output(repo, env)
        self.assertIn("a url.*.insteadOf rewrites it", out)
        self.assertIn("git config --local url.https://github.com/acme/widgets.insteadOf https://github.com/acme/widgets", out)
        self.assertIn('[url "https://github.com/acme/widgets"]', out)
        # applying the printed fix makes git use https again
        self.git(repo, "config", "--local", "url.https://github.com/acme/widgets.insteadOf", "https://github.com/acme/widgets", env=env)
        eff = subprocess.run(["git", "ls-remote", "--get-url", "origin"], cwd=repo, capture_output=True, text=True, env={**os.environ, **env}).stdout.strip()
        self.assertEqual(eff, "https://github.com/acme/widgets.git")


class FindReal(Tmp):
    def fake(self, d, name, code, body="exit 0"):
        d.mkdir(exist_ok=True)
        p = d / name
        p.write_text(f"#!/bin/sh\n{body}\n")
        p.chmod(0o755)
        return p

    def test_skips_self_symlink_and_failing_candidates(self):
        a, b, c = self.tmp / "a", self.tmp / "b", self.tmp / "c"
        a.mkdir()
        (a / "gh").symlink_to(BIN)                       # the loader itself
        self.fake(b, "gh", 1, "exit 3")                   # doesn't answer --version
        real = self.fake(c, "gh", 0, 'echo "gh version 2"')
        with mock.patch.dict(os.environ, {"PATH": os.pathsep.join(map(str, (a, b, c)))}):
            self.assertEqual(P.find_real("gh"), str(real))

    def test_none_found(self):
        with mock.patch.dict(os.environ, {"PATH": str(self.tmp)}):
            self.assertIsNone(P.find_real("gh"))


class Cli(Tmp):
    def run_bin(self, *args, env=None, argv0=None):
        e = {**os.environ, **(env or {})}
        return subprocess.run([sys.executable, "-I", str(BIN), *args], capture_output=True, text=True, env=e)

    def test_version_and_help(self):
        self.assertIn(P.VERSION, self.run_bin("--version").stdout)
        self.assertEqual(self.run_bin("token", "--help").returncode, 0)

    def test_verbosity_flag_controls_the_log_level(self):
        argv = ["register", "--relay", "http://127.0.0.1:9", "--provider", "A" * 22]
        def run(*flags, env=None):
            r = self.run_bin(*flags, *argv, env={"PARANOIAC_LOG": "", **(env or {})})
            self.assertEqual(r.returncode, 1)
            return r.stderr
        quiet = run()
        self.assertIn("error: could not fetch provider", quiet)
        self.assertNotIn("info:", quiet)
        self.assertNotIn("debug:", quiet)
        info = run("-v")
        self.assertIn("info: registering with provider", info)
        self.assertNotIn("debug:", info)
        debug = run("-vv")
        self.assertIn("debug: GET http://127.0.0.1:9/provider/", debug)
        self.assertIn("info: registering", debug)
        self.assertIn("debug:", run("-v", env={"PARANOIAC_LOG": "debug"}))  # a flag never quietens the env
        # also accepted after the command
        r = self.run_bin("register", "-v", *argv[1:], env={"PARANOIAC_LOG": ""})
        self.assertIn("info: registering", r.stderr)

    def test_install_is_a_noop_when_this_file_is_already_on_path(self):
        import shutil
        home = self.tmp / "home"
        home.mkdir()
        onpath, linkdir, elsewhere = self.tmp / "onpath", self.tmp / "links", self.tmp / "elsewhere"
        for d in (onpath, linkdir, elsewhere):
            d.mkdir()
        shutil.copy(BIN, onpath / "paranoiac")
        shutil.copy(BIN, elsewhere / "paranoiac")
        (linkdir / "paranoiac").symlink_to(elsewhere / "paranoiac")

        def install(script, path_dir, *extra):
            env = {**os.environ, "HOME": str(home), "PATH": f"{path_dir}{os.pathsep}/usr/bin:/bin"}
            return subprocess.run([sys.executable, "-I", str(script), "install", *extra],
                                  capture_output=True, text=True, env=env)

        for script, d in ((onpath / "paranoiac", onpath), (elsewhere / "paranoiac", linkdir)):  # its own dir; a link to it
            r = install(script, d)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("already on your PATH", r.stdout + r.stderr)
            self.assertFalse((home / ".local").exists())
        # not on PATH: installs into the default dir
        r = install(elsewhere / "paranoiac", onpath)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue((home / ".local" / "bin" / "paranoiac").exists())
        # an explicit --dest always installs
        r = install(onpath / "paranoiac", onpath, "--dest", str(self.tmp / "other"))
        self.assertTrue((self.tmp / "other" / "paranoiac").exists())

    def test_register_takes_relay_and_provider_from_env_but_flags_win(self):
        base = {"PARANOIAC_HOME": str(self.tmp), "PARANOIAC_LOG": "debug"}
        env = {**base, "PARANOIAC_RELAY": "http://127.0.0.1:9", "PARANOIAC_PROVIDER": "E" * 22}
        r = self.run_bin("register", env=env)
        self.assertEqual(r.returncode, 1)
        self.assertIn("GET http://127.0.0.1:9/provider/" + "E" * 22, r.stderr)
        r = self.run_bin("register", "--relay", "http://127.0.0.1:8", "--provider", "F" * 22, env=env)
        self.assertIn("GET http://127.0.0.1:8/provider/" + "F" * 22, r.stderr)
        self.assertNotIn("127.0.0.1:9", r.stderr)
        r = self.run_bin("register", env={**base, "PARANOIAC_RELAY": "", "PARANOIAC_PROVIDER": "E" * 22})
        self.assertIn("no relay", r.stderr)

    def test_set_verbosity_levels(self):
        import logging
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PARANOIAC_LOG", None)
            for v, lvl in ((0, logging.WARNING), (1, logging.INFO), (2, logging.DEBUG), (5, logging.DEBUG)):
                P.set_verbosity(v)
                self.assertEqual(P.log.level, lvl, v)
            os.environ["PARANOIAC_LOG"] = "debug"
            P.set_verbosity(0)
            self.assertEqual(P.log.level, logging.DEBUG)
        P.set_verbosity(0)

    def test_progress_lines_ignore_the_log_level(self):
        """The fingerprint / 'awaiting approval' lines are output, not log records: always shown."""
        import io, contextlib
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            P.say("fingerprint  %s", "aaaa-bbbb")
        self.assertEqual(buf.getvalue(), "paranoiac: fingerprint  aaaa-bbbb\n")

    def test_probe_mode_is_not_a_gh(self):
        self.assertEqual(self.run_bin("--version", env={P.PROBE_ENV: "1"}).returncode, 97)

    def test_git_cred_is_silent_for_other_hosts(self):
        r = subprocess.run([sys.executable, "-I", str(BIN), "git-cred", "get"], input="protocol=https\nhost=example.org\npath=a/b\n\n",
                           capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout), (0, ""))

    def test_git_cred_without_path_explains(self):
        r = subprocess.run([sys.executable, "-I", str(BIN), "git-cred", "get"], input="protocol=https\nhost=github.com\n\n",
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("useHttpPath", r.stderr)

    def make_gh(self):
        d = self.tmp / "realbin"
        d.mkdir()
        real = d / "gh"
        real.write_text('#!/bin/sh\necho "real gh $* token=${GH_TOKEN:-none}"\n')
        real.chmod(0o755)
        mine = self.tmp / "mybin"
        mine.mkdir()
        (mine / "gh").symlink_to(BIN)
        return mine, d

    def env_for(self, mine, real, **extra):
        env = {**os.environ, "PATH": f"{mine}{os.pathsep}{real}{os.pathsep}/usr/bin:/bin", "PARANOIAC_HOME": str(self.tmp / "home")}
        for k in ("GH_TOKEN", "GH_REPO", "PARANOIAC_REPO"):
            env.pop(k, None)
        return {**env, **extra}

    def test_gh_loader_without_a_repo_just_execs_the_real_gh(self):
        mine, real = self.make_gh()
        r = subprocess.run([str(mine / "gh"), "--version"], capture_output=True, text=True, env=self.env_for(mine, real), cwd=self.tmp)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "real gh --version token=none"))
        r = subprocess.run([str(mine / "gh"), "api", "user"], capture_output=True, text=True, env=self.env_for(mine, real), cwd=self.tmp)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "real gh api user token=none"))  # no repo: nothing set, never an error

    def test_gh_loader_leaves_an_existing_gh_token_alone(self):
        mine, real = self.make_gh()
        r = subprocess.run([str(mine / "gh"), "api", "user"], capture_output=True, text=True,
                           env=self.env_for(mine, real, GH_TOKEN="mine", PARANOIAC_REPO="a/b"), cwd=self.tmp)
        self.assertEqual(r.stdout.strip(), "real gh api user token=mine")

    def test_gh_loader_sets_the_token_for_every_command_when_it_has_a_repo(self):
        mine, real = self.make_gh()
        home = self.tmp / "home"
        home.mkdir()
        (home / "identity.json").write_text(json.dumps({"version": 2, "consumerId": "c_test", "psk": P.b64url(b"k" * 32), "relay": "http://127.0.0.1:9"}))
        with mock.patch.dict(os.environ, {"PARANOIAC_HOME": str(home)}):  # a cached token: no relay needed
            ident = P.load_identity()
            key = P._cache_key(ident, "github-app", "github.com", "acme", "widgets", {"contents": "write"})
            P.cache_put(key, "ghs_cached", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 3600)))
        env = self.env_for(mine, real, PARANOIAC_REPO="acme/widgets")
        for args in (["auth", "token"], ["auth", "login"], ["--version"], ["api", "-R", "other/repo", "x"]):
            r = subprocess.run([str(mine / "gh"), *args], capture_output=True, text=True, env=env, cwd=self.tmp)
            self.assertEqual(r.stdout.strip(), f"real gh {' '.join(args)} token=ghs_cached", r.stderr)  # no gh knowledge: uniform


if __name__ == "__main__":
    unittest.main()
