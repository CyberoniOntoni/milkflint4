include $(TOPDIR)/rules.mk

PKG_NAME:=milkflint-apps
PKG_VERSION:=6.1
PKG_RELEASE:=2

# nDPI is linked into the program: nothing else on the router uses it
PKG_SOURCE:=nDPI-$(PKG_VERSION)-qubitowl.tar.gz
PKG_SOURCE_URL:=https://codeload.github.com/ntop/nDPI/tar.gz/refs/tags/$(PKG_VERSION)-qubitowl?
PKG_HASH:=b2d56b585d5f0196c104ed566e41945b19e9f968842e698daf6b462179b6c962
PKG_BUILD_DIR:=$(BUILD_DIR)/nDPI-$(PKG_VERSION)-qubitowl

# nDPI's readers of TLS, QUIC, DNS and DHCP are free for not-for-profit use only
PKG_LICENSE:=MIT LGPL-3.0-or-later
PKG_LICENSE_FILES:=COPYING

PKG_FIXUP:=autoreconf
PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk

define Package/milkflint-apps
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Names the applications in the traffic statistics
  DEPENDS:=+nlbwmon +kmod-nfnetlink-log +kmod-nf-conntrack-netlink
  USERID:=milkapps=456:milkapps=456
endef

define Package/milkflint-apps/description
  Reads copies of the first packets of each connection and tells nlbwmon which
  application it belongs to. Hardware flow offloading stays on: a connection is
  offloaded after those packets. Off until milkflint.datastats.apps is 1.
endef

CONFIGURE_ARGS += --with-only-libndpi --disable-shared
TARGET_CFLAGS += -ffunction-sections -fdata-sections
TARGET_LDFLAGS += -Wl,--gc-sections

define Build/Compile
	$(call Build/Compile/Default,-C $(PKG_BUILD_DIR)/src/lib)
	$(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_LDFLAGS) -Wall -Wextra \
		-I$(PKG_BUILD_DIR)/src/include -o $(PKG_BUILD_DIR)/milkflint-apps \
		./src/milkflint-apps.c $(PKG_BUILD_DIR)/src/lib/libndpi.a -lm -lpthread
endef

define Package/milkflint-apps/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/etc/init.d $(1)/etc/uci-defaults $(1)/usr/share/nlbwmon $(1)/usr/share/milkflint-apps
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/milkflint-apps $(1)/usr/sbin/
	$(INSTALL_BIN) ./files/milkflint-apps.init $(1)/etc/init.d/milkflint-apps
	$(INSTALL_DATA) ./files/milkflint-apps.defaults $(1)/etc/uci-defaults/14_milkflint-apps
	$(INSTALL_DATA) ./files/copy.nft $(1)/usr/share/milkflint-apps/
	$(INSTALL_DATA) ./files/apps $(1)/usr/share/nlbwmon/protocols.apps
endef

$(eval $(call BuildPackage,milkflint-apps))
