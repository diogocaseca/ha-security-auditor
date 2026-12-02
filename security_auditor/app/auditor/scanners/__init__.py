"""Scanners: cada um recebe um ScanContext e devolve uma lista de Finding."""

from __future__ import annotations

from .addon_image import AddonImageScanner
from .addon_perms import AddonPermissionsScanner
from .addon_source import AddonSourceScanner
from .base import ScanContext, Scanner
from .blocklist import BlocklistScanner
from .code_threats import CodeThreatScanner
from .deps import DependencyScanner
from .integrity import IntegrityScanner
from .obfuscation import ObfuscationScanner
from .public_files import PublicFilesScanner
from .repo_signals import RepoSignalsScanner
from .static import StaticAnalysisScanner
from .traffic import TrafficScanner

__all__ = ["ScanContext", "Scanner", "default_scanners"]


def default_scanners() -> list[Scanner]:
    """Scanners ativos, na ordem de execução."""
    return [
        # Fase 1: integrações customizadas e www/
        StaticAnalysisScanner(),
        ObfuscationScanner(),
        DependencyScanner(),
        IntegrityScanner(),
        # Arquivos sensíveis em www/, publicada em /local/ sem login (só nomes; rápido). Depois da integridade,
        # que separa os arquivos que vieram iguais na release oficial do card.
        PublicFilesScanner(),
        # Lista negra (comunitária e pessoal): comparação local, rápida. Depois da integridade, que decide qual
        # registro do HACS é o instalado quando dois repositórios usam a mesma pasta.
        BlocklistScanner(),
        RepoSignalsScanner(),
        # Domínios citados no código contra a lista de ameaças (baixada do GitHub, comparada aqui)
        CodeThreatScanner(),
        # Fase 2: outros add-ons
        AddonPermissionsScanner(),
        AddonSourceScanner(),
        TrafficScanner(),
        AddonImageScanner(),  # por último: é a etapa mais demorada
    ]
