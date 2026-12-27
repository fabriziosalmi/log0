class Log0 < Formula
  desc "Single-node, NVMe-first, log-shaped data search engine"
  homepage "https://github.com/fabriziosalmi/log0"
  version "1.3.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/fabriziosalmi/log0/releases/download/v1.3.0/log0-v1.3.0-aarch64-apple-darwin.tar.gz"
      sha256 "fe6bc0c816e30511465fe3b10afcfe2b77c95ec45f722bb12d781584d1ae0639"
    end
  end

  on_linux do
    if Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/fabriziosalmi/log0/releases/download/v1.3.0/log0-v1.3.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "0f30827e6d997394964647573669aa39cf35000bcf393b5debb22fc10fd247cc"
    elsif Hardware::CPU.intel?
      url "https://github.com/fabriziosalmi/log0/releases/download/v1.3.0/log0-v1.3.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "880edf0d305f453dd7117cbb4bc6800c37afe290be501fa267e596db5b99b9e3"
    end
  end

  def install
    bin.install "log0"
  end

  test do
    assert_match "log0", shell_output("#{bin}/log0 --help")
  end
end
