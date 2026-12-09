class Log0 < Formula
  desc "Single-node, NVMe-first, log-shaped data search engine"
  homepage "https://github.com/fabriziosalmi/log0"
  version "0.2.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/fabriziosalmi/log0/releases/download/v0.2.0/log0-v0.2.0-aarch64-apple-darwin.tar.gz"
      sha256 "cabeeddc01fc59eecdfa2f1d395e94d6327469e51e8e6f5cc081fcd3be0bcab2"
    end
  end

  on_linux do
    if Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/fabriziosalmi/log0/releases/download/v0.2.0/log0-v0.2.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "1817502d3735139e97703932fca6d2346e6f5c45bd29a36aa7e974e27fbb8724"
    elsif Hardware::CPU.intel?
      url "https://github.com/fabriziosalmi/log0/releases/download/v0.2.0/log0-v0.2.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "92cc8d99c949e8015ed4702afc65f4097ca2fbb6f36cd8a7d993ae926c2d25d0"
    end
  end

  def install
    bin.install "log0"
  end

  test do
    assert_match "log0", shell_output("#{bin}/log0 --help")
  end
end
