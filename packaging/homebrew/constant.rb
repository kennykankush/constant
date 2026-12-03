class Constant < Formula
  desc "One unedited agent memory, re-amped across Codex, Claude Code, OpenCode, ACP agents, and plugins"
  homepage "https://constant.sh"
  version "0.10.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/828961503",
          headers: ["Accept: application/octet-stream"]
      sha256 "70d25e2ed84e0af5a3501fe78c7b98d6133246cccb48670f7689403adfca3def"
    end
    on_intel do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/828961500",
          headers: ["Accept: application/octet-stream"]
      sha256 "d8236d3061d64373a1d62b9bcf1575c86a12b7b46db9bedbf318f64a82b11dbe"
    end
  end

  on_linux do
    on_intel do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/828961502",
          headers: ["Accept: application/octet-stream"]
      sha256 "df9b8eb0ee7a659d29b675e2e9a999c59627c8647fa9cd4edb8d79090fe739b9"
    end
  end

  def install
    bin.install "constant"
  end

  test do
    assert_match "constant #{version}", shell_output("#{bin}/constant --version")
  end
end
