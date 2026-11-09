"""Which .NET calls are crypto decision points a rule should read (dossier 0023).

The knowledge base's reason for a decision point says whether an argument carries a parameter
(`RSA.Create`: "a key size or ECCurve is the argument") or the class alone names the algorithm
(`Aes.Create`). `NO_PARAMETER` names the decision points whose reason names an argument the
scan still cannot see, and why, so the coverage measure lists them as explained.
"""

from __future__ import annotations

import re

from cbom_binary_scanner._internal.params.dotnet_api_generated import DOTNET_DECISIONS

# (pattern over `Namespace/Type.Method`) -> why the call carries no parameter of its own.
NO_PARAMETER: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern), reason)
    for pattern, reason in (
        (
            r"/(RSA|DSA|ECDsa|ECDiffieHellman)\.<ctor>$",
            "an abstract class: its constructor takes nothing; the concrete class's constructor "
            "(new RSACng(2048)) or Create(int) carries the size",
        ),
        (
            r"/(RSACng|RSACryptoServiceProvider|RSAOpenSsl|DSACryptoServiceProvider|ECDsaCng"
            r"|ECDiffieHellmanCng)\.Create$",
            "a static method inherited from the base class: C# compiles RSACng.Create(2048) as "
            "RSA.Create(2048), which the rules read",
        ),
        (
            r"/SslStream\.<ctor>$",
            "(stream, leaveOpen, certificate callbacks): the protocols are chosen at "
            "AuthenticateAs*, which the rules read",
        ),
    )
)


def no_parameter(name: str) -> str | None:
    """Why `Namespace/Type.Method` carries no parameter, or None."""
    return next((reason for pattern, reason in NO_PARAMETER if pattern.search(name)), None)


def is_dotnet_crypto_api(name: str) -> bool:
    """A decision point a rule should read: one no rule reads is reported as unclassified."""
    return name in DOTNET_DECISIONS and no_parameter(name) is None
