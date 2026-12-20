# Builds the package with the tools of OPNsense itself: run "make package" there as root,
# or use build.sh from another machine.
PLUGIN_NAME=		ruletester
PLUGIN_VERSION=		0.2.1
PLUGIN_COMMENT=		OPNsense Rule Tester: which rule passes or blocks a connection
PLUGIN_WWW=		https://github.com/fschick/opnsense-rule-tester
PLUGIN_MAINTAINER=	N/A
# The only OPNsense series this version was tested with
PLUGIN_ABI=		26.7

PKGNAME=	os-${PLUGIN_NAME}
STAGE=		${.CURDIR}/work
DIST=		${.CURDIR}/dist
PREFIX=		/usr/local
VERSION_FILE=	${STAGE}${PREFIX}/opnsense/version/${PLUGIN_NAME}

test:
	python3 ${.CURDIR}/tests/test_rule_tester.py

package: clean
	@mkdir -p ${STAGE}${PREFIX}/opnsense/version ${DIST}
	@cp -R ${.CURDIR}/src/ ${STAGE}${PREFIX}
	@find ${STAGE} -name __pycache__ -exec rm -rf {} +
	@find ${STAGE} -type d -exec chmod 755 {} +
	@find ${STAGE} -type f -exec chmod 644 {} +
	@find ${STAGE}${PREFIX}/opnsense/scripts -type f -exec chmod 755 {} +
# Read by System > Firmware; tier 4 means: not supported by the OPNsense project.
	@printf '{"product_abi": "%s", "product_id": "%s", "product_name": "%s", "product_tier": "4", "product_version": "%s", "product_website": "%s"}\n' \
	    "${PLUGIN_ABI}" "${PKGNAME}" "${PLUGIN_NAME}" "${PLUGIN_VERSION}" "${PLUGIN_WWW}" > ${VERSION_FILE}
	@(cd ${STAGE} && find usr -type f | sort | sed 's:^:/:') > ${STAGE}/plist
	@printf '%s\n' \
	    'name: "${PKGNAME}"' \
	    'version: "${PLUGIN_VERSION}"' \
	    'origin: "opnsense/${PKGNAME}"' \
	    'comment: "${PLUGIN_COMMENT}"' \
	    'maintainer: "${PLUGIN_MAINTAINER}"' \
	    'www: "${PLUGIN_WWW}"' \
	    'prefix: "${PREFIX}"' \
	    'categories: [ "net-mgmt" ]' \
	    'licenselogic: "single"' \
	    'licenses: [ "BSD2CLAUSE" ]' \
	    'arch: "freebsd:*:*"' \
	    'abi: "FreeBSD:*:*"' > ${STAGE}/+MANIFEST
	@cp ${.CURDIR}/pkg-descr ${STAGE}/+DESC
	@sed 's/%%PLUGIN_ABI%%/${PLUGIN_ABI}/' ${.CURDIR}/+POST_INSTALL > ${STAGE}/+POST_INSTALL
	@cp ${.CURDIR}/+POST_DEINSTALL ${STAGE}/+POST_DEINSTALL
	@pkg create -m ${STAGE} -r ${STAGE} -p ${STAGE}/plist -o ${DIST}
	@rm -rf ${STAGE}

clean:
	@rm -rf ${STAGE} ${DIST}

.PHONY: test package clean
.MAIN: package
