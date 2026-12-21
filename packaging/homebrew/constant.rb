class Constant < Formula
  desc "Local-first agent cognition layer for Claude Code, Codex, OpenCode, and Antigravity"
  homepage "https://constant.sh"
  version "0.17.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/918024476",
          headers: ["Accept: application/octet-stream"]
      sha256 "5641beca1366ea8631cf11009cc241b88ca0b9c099b9675f7c6c9a3ce33fb0b2"
    end
    on_intel do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/918024475",
          headers: ["Accept: application/octet-stream"]
      sha256 "861d4b16ff2c744edc40843a7bd738f1fea8e5a174b39ee73e84615221c0483a"
    end
  end

  on_linux do
    on_intel do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/918024477",
          headers: ["Accept: application/octet-stream"]
      sha256 "4c006cdff1ad29464d3596b04f8365eb2007717f8c9b8beacb078c7338e9cc4a"
    end
  end

  def install
    bin.install "constant"
  end

  test do
    assert_match "constant #{version}", shell_output("#{bin}/constant --version")
  end
end
