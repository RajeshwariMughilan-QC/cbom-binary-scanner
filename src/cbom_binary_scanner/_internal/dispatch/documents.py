"""Documents that ship inside packages: known files, not unreadable ones (dossier 0034).

Scanning real packages (composer.phar, phpunit.phar, published gems) reported every licence,
README and stylesheet as an `unrecognizedFormat` gap -- 27 in composer.phar, 76 in phpunit.phar
-- so a fully read package looked incomplete, and the gaps that matter (C sources inside a gem's
native extension, which no reader covers) were lost among them. These files hold prose, markup or
build instructions, never code the scanner could miss crypto in: they are known, as a jar's
`META-INF` bookkeeping is (managed/jar_metadata.py).

Configuration formats (`.json`, `.yml`, `.xml`, `.properties`, `.conf`) are not listed: the
config reader sees every file first, and a config it cannot place raises its own, more specific
gap. Source code in languages the scanner does not read (`.c`, `.java`) stays a gap.
"""

from __future__ import annotations

import re

# Names packages use for their prose and build files, with or without an extension.
_NAMES = re.compile(
    r"^(?:LICEN[CS]E|COPYING|COPYRIGHT|NOTICE|AUTHORS|CONTRIBUTORS|CREDITS|CHANGELOG|CHANGES|"
    r"HISTORY|NEWS|README|SECURITY|CODE_OF_CONDUCT|CONTRIBUTING|UPGRADING|Manifest|"
    r"Dockerfile|Makefile|Rakefile|Gemfile|Gemfile\.lock|Procfile|Vagrantfile)"
    r"(?:[._-][\w.-]*)?$",
    re.IGNORECASE,
)
# Prose, markup, styles, images and editor / VCS settings.
_EXTENSIONS = frozenset({
    "md", "markdown", "rst", "adoc", "txt", "rdoc", "textile", "org",
    "css", "scss", "less", "svg", "png", "jpg", "jpeg", "gif", "ico", "webp",
    "woff", "woff2", "ttf", "eot", "xsd", "dtd", "tpl", "twig", "mustache", "hbs",
    "gitignore", "gitattributes", "dockerignore", "editorconfig", "npmignore",
    "map",  # source maps: the code they describe is read itself
})  # fmt: skip


def is_document(display_name: str) -> bool:
    """A package's prose / markup / style file (`app.phar!/LICENSE`, `x.gem!/README.md`)."""
    name = display_name.replace("\\", "/").rsplit("!/", 1)[-1].rsplit("/", 1)[-1]
    if not name:
        return False
    if _NAMES.match(name):
        return True
    _, dot, ext = name.rpartition(".")
    return bool(dot) and ext.lower() in _EXTENSIONS
