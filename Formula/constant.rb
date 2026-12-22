class Constant < Formula
  desc "Local-first agent cognition layer for Claude Code, Codex, OpenCode, and Antigravity"
  homepage "https://constant.sh"
  version "0.17.1"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/kennykankush/constant/releases/download/v0.17.1/constant-v0.17.1-aarch64-apple-darwin.tar.gz"
      sha256 "fa7a966cfc0822f61e9c32120dfeea54ff1639c31053e040d60fe35ef1aab0c1"
    end
    on_intel do
      url "https://github.com/kennykankush/constant/releases/download/v0.17.1/constant-v0.17.1-x86_64-apple-darwin.tar.gz"
      sha256 "0685a95bca4489748c2ff4cd20ab254293ee216300d50d74997f2708dc06a26a"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/kennykankush/constant/releases/download/v0.17.1/constant-v0.17.1-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "38e39b609b8b647e95a0e02200dc3232d739805f5033a72065c77ea950bce8d1"
    end
  end

  def install
    bin.install "constant"
  end

  test do
    assert_match "constant #{version}", shell_output("#{bin}/constant --version")
  end
end
