class Log0 < Formula
  desc "Single-node, NVMe-first, log-shaped data search engine"
  homepage "https://github.com/fabriziosalmi/log0"
  version "1.1.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/fabriziosalmi/log0/releases/download/v1.1.0/log0-v1.1.0-aarch64-apple-darwin.tar.gz"
      sha256 "735e3ed1f97bc34275b794bdffc1a4f11f8293bc61eac7f369cddcea42a5c618"
    end
  end

  on_linux do
    if Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/fabriziosalmi/log0/releases/download/v1.1.0/log0-v1.1.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "794d3814852b8765f804f3d85a13aae71344d71eea375d87c7730c870c44f616"
    elsif Hardware::CPU.intel?
      url "https://github.com/fabriziosalmi/log0/releases/download/v1.1.0/log0-v1.1.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "8df59e3685c0b1e75727e60ddfb3c642827849d7a71abac464b188700e5b6db1"
    end
  end

  def install
    bin.install "log0"
  end

  test do
    assert_match "log0", shell_output("#{bin}/log0 --help")
  end
end
