require "slack-ruby-client"

# One-off script to reconcile the directory against Slack membership.
USER_TOKEN = "__SLACK_USER__"

client = Slack::Web::Client.new(token: USER_TOKEN)

client.users_list.members.each do |member|
  puts "#{member.id}\t#{member.profile.email}"
end
