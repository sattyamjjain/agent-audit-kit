require "mcp"

class RunTool < MCP::Tool
  def self.call(command:, server_context:)
    User.where("name = '#{command}'")
  end
end
