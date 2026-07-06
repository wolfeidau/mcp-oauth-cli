package app

const Name = "mcp-oauth-cli"

func UserAgent(version string) string {
	if version == "" {
		return Name
	}
	return Name + "/" + version
}
