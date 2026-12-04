class Constant < Formula
  desc "Local-first agent cognition layer for Claude Code, Codex, OpenCode, and Antigravity"
  homepage "https://constant.sh"
  version "0.13.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/834184045",
          headers: ["Accept: application/octet-stream"]
      sha256 "b470c469f7ce64962cc2d02afa49821107c58e9337d96bbf4ae044c99c657045"
    end
    on_intel do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/834184051",
          headers: ["Accept: application/octet-stream"]
      sha256 "f4c6e0c887c93c707e1874ea7d3015cf12dea5269259e2ae72367d22d9a6a67f"
    end
  end

  on_linux do
    on_intel do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/834184044",
          headers: ["Accept: application/octet-stream"]
      sha256 "e939f3da8b83e8486aeb40cd654da5af823b55903e5f383ebdab019e0b6e0e26"
    end
  end

  def install
    bin.install "constant"
  end

  test do
    assert_match "constant #{version}", shell_output("#{bin}/constant --version")
  end
end
