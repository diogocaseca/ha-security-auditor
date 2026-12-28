"""Scanners: cada um recebe um ScanContext e devolve uma lista de Finding."""

from __future__ import annotations

from .addon_exposure import AddonExposureScanner
from .addon_image import AddonImageScanner
from .addon_perms import AddonPermissionsScanner
from .addon_source import AddonSourceScanner
from .base import ScanContext, Scanner
from .blocklist import BlocklistScanner
from .code_threats import CodeThreatScanner
from .deps import DependencyScanner
from .ha_config import HaConfigScanner
from .ha_users import HaUsersScanner
from .ha_versions import HaVersionsScanner
from .integrity import IntegrityScanner
from .obfuscation import ObfuscationScanner
from .packages import PackageScanner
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
        PackageScanner(),  # código dentro de .whl, .zip...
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
        # O próprio Home Assistant: configuração (arquivos locais) e versões/avisos de segurança do Core
        HaConfigScanner(),
        HaVersionsScanner(),
        HaUsersScanner(),  # só com verificar_usuarios ligado
        # Fase 2: outros add-ons
        AddonPermissionsScanner(),
        AddonExposureScanner(),  # portas abertas e opções que enfraquecem o acesso
        AddonSourceScanner(),
        TrafficScanner(),
        AddonImageScanner(),  # por último: é a etapa mais demorada
    ]
