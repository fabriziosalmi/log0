class Log0 < Formula
  desc "Single-node, NVMe-first, log-shaped data search engine"
  homepage "https://github.com/fabriziosalmi/log0"
  version "1.0.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/fabriziosalmi/log0/releases/download/v1.0.0/log0-v1.0.0-aarch64-apple-darwin.tar.gz"
      sha256 "bb19b5000115d95ceeb13eeb840d74f8dbee7adb7233cf8fa25782aba88750ea"
    end
  end

  on_linux do
    if Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/fabriziosalmi/log0/releases/download/v1.0.0/log0-v1.0.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "1f39ed7b8bef009e7b98031d0b28bbd1fc5b3d892b9280dd44675ab46b9ff075"
    elsif Hardware::CPU.intel?
      url "https://github.com/fabriziosalmi/log0/releases/download/v1.0.0/log0-v1.0.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "b90199ad65a6a6df455849a2193189d04cf178ca90e9fab79d81639790db3728"
    end
  end

  def install
    bin.install "log0"
  end

  test do
    assert_match "log0", shell_output("#{bin}/log0 --help")
  end
end
