class Constant < Formula
  desc "One unedited agent memory, re-amped across Codex, Claude Code, OpenCode, Antigravity, ACP agents, and plugins"
  homepage "https://constant.sh"
  version "0.11.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/829128417",
          headers: ["Accept: application/octet-stream"]
      sha256 "6f854311ef23dcd495cd88f7af1fbbc20e6952f55c6037e8add0ff1a6abe70c7"
    end
    on_intel do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/829128414",
          headers: ["Accept: application/octet-stream"]
      sha256 "28f124c605aecedd3e30d1d7db331a6ce01f40bf40df8e25f885d7a981b102e4"
    end
  end

  on_linux do
    on_intel do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/829128419",
          headers: ["Accept: application/octet-stream"]
      sha256 "b5c8ee480b487b52cdf600ad5d40b7ebb80e805d8a9e4acac4f8afefa2368fb2"
    end
  end

  def install
    bin.install "constant"
  end

  test do
    assert_match "constant #{version}", shell_output("#{bin}/constant --version")
  end
end
