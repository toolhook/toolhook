# Apache-2.0 Homebrew Formula for ToolHook Local Edge CLI
class Toolhook < Formula
  desc "Zero-port private tunnel, zero-config OAuth 2.1, and local guardrails for AI agents"
  homepage "https://toolhook.dev"
  license "Apache-2.0"
  version "1.2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://get.toolhook.dev/releases/v1.2.0/toolhook-darwin-arm64"
      sha256 "cb32752a59276408c6771c56fd6393690043175658d15eb324a61341b129f89e"
    else
      url "https://get.toolhook.dev/releases/v1.2.0/toolhook-darwin-x64"
      sha256 "81620d9deda0ebb873ad5c46bda5137cdbc837c1b33549aa60a0b40c22169b37"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://get.toolhook.dev/releases/v1.2.0/toolhook-linux-arm64-musl"
      sha256 "8eea25fddadea6e00aaddc9d7acc7acbb8609530b2058d7c1d88bfd383b2a518"
    else
      url "https://get.toolhook.dev/releases/v1.2.0/toolhook-linux-x64-musl"
      sha256 "69d523ec3c39b561cd8184c7b9a4871fd60a40dda8390dd59f80bff0f5272702"
    end
  end

  def install
    artifact = if OS.mac?
      Hardware::CPU.arm? ? "toolhook-darwin-arm64" : "toolhook-darwin-x64"
    else
      Hardware::CPU.arm? ? "toolhook-linux-arm64-musl" : "toolhook-linux-x64-musl"
    end
    bin.install artifact => "toolhook"
  end

  test do
    assert_match "1.2.0", shell_output("#{bin}/toolhook --version")
  end
end
