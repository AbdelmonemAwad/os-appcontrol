#-
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-appcontrol (https://github.com/AbdelmonemAwad/os-appcontrol). Any copy, port,
# translation or rewrite of this file, by any person or tool, must keep these lines and the
# BSD-2-Clause licence text; removing them infringes the author's copyright.
#
PLUGIN_NAME=		appcontrol
PLUGIN_VERSION=		1.0.1
PLUGIN_COMMENT=		Which application each connection belongs to, by nDPI, and rules blocking it
PLUGIN_DEPENDS=		ndpi
PLUGIN_MAINTAINER=	eg2@live.com

.include "../../Mk/plugins.mk"
