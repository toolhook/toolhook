# Apache-2.0 Homebrew Formula for ToolHook Local Edge CLI
# Automatically updated by GitHub Actions release workflow.
class Toolhook < Formula
  desc "Zero-port private tunnel, zero-config OAuth 2.1, and local guardrails for AI Agent tools"
  homepage "https://toolhook.dev"
  license "Apache-2.0"
  version "1.1.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/toolhook/toolhook/releases/download/v1.1.0/toolhook-aarch64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_RELEASE_SHA256_DARWIN_ARM64"
    else
      url "https://github.com/toolhook/toolhook/releases/download/v1.1.0/toolhook-x86_64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_RELEASE_SHA256_DARWIN_X64"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/toolhook/toolhook/releases/download/v1.1.0/toolhook-aarch64-unknown-linux-musl.tar.gz"
      sha256 "REPLACE_WITH_RELEASE_SHA256_LINUX_ARM64"
    else
      url "https://github.com/toolhook/toolhook/releases/download/v1.1.0/toolhook-x86_64-unknown-linux-musl.tar.gz"
      sha256 "REPLACE_WITH_RELEASE_SHA256_LINUX_X64"
    end
  end

  def install
    bin.install "toolhook"
  end

  test do
    assert_match "1.1.0", shell_output("#{bin}/toolhook --version")
  end
end
