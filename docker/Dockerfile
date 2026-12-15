# ============================================================================
# frida 16.5.7 源码构建环境（ScllQk 反检测魔改编译用）
#
# 依赖版本（2026-08 实测）：
#   - Ubuntu 22.04 amd64 + build-essential + python3.11
#   - Android NDK r25c（frida 16.5.7 硬性要求：releng/env_android.py NDK_REQUIRED=25）
#   - valac/meson/ninja 用源码树自带 deps/toolchain（configure 时本地构建）
#   - Node >= 18（frida-gum 构建 JS runtime 需要；ubuntu 22.04 自带 12.22 太老）
#
# 平台：锁定 linux/amd64（NDK r25c 官方 Linux 包只有 x86_64 工具链）。
# Apple Silicon 需 Docker Desktop 开启 "Use Rosetta for x86_64/amd64 emulation"。
#
# 构建：docker build --platform linux/amd64 -t frida-build-env docker/
# ============================================================================

FROM --platform=linux/amd64 ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

# ---- 系统工具 ----
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        git curl wget unzip bzip2 xz-utils file \
        ca-certificates \
        nodejs patch gnupg fakeroot \
        fontconfig fonts-dejavu-core \
        bison flex autoconf automake libtool cmake gettext \
    && rm -rf /var/lib/apt/lists/*

# ---- Python 3.11（必须！vendored meson 1.4.99 在 Python 3.10 下
#      `from .. import build` 报 ImportError: cannot import name 'build'） ----
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3.11 python3.11-dev \
    && update-alternatives --install /usr/bin/python3 python3 /usr/bin/python3.11 100 \
    && update-alternatives --set python3 /usr/bin/python3.11 \
    && rm -rf /var/lib/apt/lists/*

# ---- Node.js >= 18 ----
RUN curl -fsSL -o /tmp/node.tar.xz \
        https://npmmirror.com/mirrors/node/v20.18.0/node-v20.18.0-linux-x64.tar.xz && \
    tar -xf /tmp/node.tar.xz -C /opt && \
    ln -sf /opt/node-v20.18.0-linux-x64/bin/node /usr/local/bin/node && \
    ln -sf /opt/node-v20.18.0-linux-x64/bin/npm /usr/local/bin/npm && \
    rm -f /tmp/node.tar.xz

# ---- Android NDK r25c（25.2.9519653） ----
# 腾讯云镜像优先（dl.google.com 国内不可达）；GitHub Actions 等海外环境自动回落官方源
RUN (curl -fsSL -A "Mozilla/5.0" -o /tmp/ndk.zip \
        https://mirrors.cloud.tencent.com/AndroidSDK/android-ndk-r25c-linux.zip \
      || curl -fsSL -o /tmp/ndk.zip \
        https://dl.google.com/android/repository/android-ndk-r25c-linux.zip) \
    && unzip -q /tmp/ndk.zip -d /opt \
    && rm -f /tmp/ndk.zip

ENV ANDROID_NDK_ROOT=/opt/android-ndk-r25c
ENV PATH="$PATH:/opt/android-ndk-r25c/toolchains/llvm/prebuilt/linux-x86_64/bin"

WORKDIR /workspace
