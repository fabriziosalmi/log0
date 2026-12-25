class Log0 < Formula
  desc "Single-node, NVMe-first, log-shaped data search engine"
  homepage "https://github.com/fabriziosalmi/log0"
  version "1.2.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/fabriziosalmi/log0/releases/download/v1.2.0/log0-v1.2.0-aarch64-apple-darwin.tar.gz"
      sha256 "c635b2365303b3dae6e9d2b647c60ee755158f6832313f8e027fd847e505f895"
    end
  end

  on_linux do
    if Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/fabriziosalmi/log0/releases/download/v1.2.0/log0-v1.2.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "355cefc8ed256caa8af9911eed7aa1ecddccfadc64e01698d87949be5d536012"
    elsif Hardware::CPU.intel?
      url "https://github.com/fabriziosalmi/log0/releases/download/v1.2.0/log0-v1.2.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "15238d4fe4f84fd2038b51aa008e260b29d0579bed6cf64304b20102a29a6584"
    end
  end

  def install
    bin.install "log0"
  end

  test do
    assert_match "log0", shell_output("#{bin}/log0 --help")
  end
end
