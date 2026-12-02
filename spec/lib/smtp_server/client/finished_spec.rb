# frozen_string_literal: true

require "rails_helper"

module SMTPServer

  describe Client do
    let(:ip_address) { "1.2.3.4" }
    let(:server) { create(:server) }
    subject(:client) { described_class.new(ip_address) }

    let(:credential) { create(:credential, server: server, type: "SMTP") }
    let(:auth_plain) { credential&.to_smtp_plain }
    let(:mail_from) { "test@example.com" }
    let(:rcpt_to) { "test@example.com" }

    before do
      client.handle("HELO test.example.com")
      client.handle("AUTH PLAIN #{auth_plain}") if auth_plain
      client.handle("MAIL FROM: #{mail_from}")
      client.handle("RCPT TO: #{rcpt_to}")
    end

    describe "when finished sending data" do
      context "when the . character does not end with a <CR>" do
        it "does nothing" do
          allow(Postal::Config.smtp_server).to receive(:max_message_size).and_return(1)
          client.handle("DATA")
          client.handle("Subject: Hello")
          client.handle("\r")
          expect(client.handle(".")).to be nil
        end
      end

      context "when the data before the . character does not end with a <CR>" do
        it "does nothing" do
          allow(Postal::Config.smtp_server).to receive(:max_message_size).and_return(1)
          client.handle("DATA")
          client.handle("Subject: Hello")
          expect(client.handle(".\r")).to be nil
        end
      end

      context "when the data is larger than the maximum message size" do
        it "returns an error and resets the state" do
          allow(Postal::Config.smtp_server).to receive(:max_message_size).and_return(1)
          client.handle("DATA")
          client.handle("a" * 1024 * 1024 * 10)
          client.handle("\r")
          expect(client.handle(".\r")).to eq "552 Message too large (maximum size 1MB)"
        end
      end

      context "when a loop is detected" do
        it "returns an error and resets the state" do
          client.handle("DATA")
          client.handle("Received: from example1.com by #{Postal::Config.postal.smtp_hostname}")
          client.handle("Received: from example2.com by #{Postal::Config.postal.smtp_hostname}")
          client.handle("Received: from example1.com by #{Postal::Config.postal.smtp_hostname}")
          client.handle("Received: from example2.com by #{Postal::Config.postal.smtp_hostname}")
          client.handle("Subject: Test")
          client.handle("From: #{mail_from}")
          client.handle("To: #{rcpt_to}")
          client.handle("")
          client.handle("This is a test message")
          client.handle("\r")
          expect(client.handle(".\r")).to eq "550 Loop detected"
        end
      end

      context "when the email content is not suitable for the credential" do
        it "returns an error and resets the state" do
          client.handle("DATA")
          client.handle("Subject: Test")
          client.handle("From: invalid@krystal.uk")
          client.handle("To: #{rcpt_to}")
          client.handle("")
          client.handle("This is a test message")
          client.handle("\r")
          expect(client.handle(".\r")).to eq "530 From/Sender name is not valid"
        end
      end

      context "when authorising the sender of an outgoing email" do
        let!(:domain) { create(:domain, owner: server) }

        def send_message_with_headers(*headers)
          client.handle("DATA")
          client.handle("Subject: Test")
          headers.each { |header| client.handle(header) }
          client.handle("To: #{rcpt_to}")
          client.handle("")
          client.handle("This is a test message")
          client.handle("\r")
          client.handle(".\r")
        end

        context "when the From address is not authenticated but the Sender address is" do
          context "when the server allows the Sender header" do
            let(:server) { create(:server, allow_sender: true) }

            it "accepts the message" do
              result = send_message_with_headers("From: someone@unverified.example", "Sender: test@#{domain.name}")
              expect(result).to eq "250 OK"
            end
          end

          context "when the server does not allow the Sender header" do
            it "rejects the message" do
              result = send_message_with_headers("From: someone@unverified.example", "Sender: test@#{domain.name}")
              expect(result).to eq "530 From/Sender name is not valid"
            end
          end
        end

        context "when the server has a domain that can be used for any address" do
          let!(:domain) { create(:domain, owner: server, use_for_any: true) }

          it "accepts a From address on any domain" do
            result = send_message_with_headers("From: someone@unverified.example")
            expect(result).to eq "250 OK"
          end
        end

        context "when the From header has several addresses and one is not authenticated" do
          it "rejects the message" do
            result = send_message_with_headers("From: Eve <someone@unverified.example>, Me <test@#{domain.name}>")
            expect(result).to eq "530 From/Sender name is not valid"
          end
        end

        context "when the credential is not restricted and the message has two authenticated From headers" do
          it "accepts the message as before" do
            result = send_message_with_headers("From: alice@#{domain.name}", "From: bob@#{domain.name}")
            expect(result).to eq "250 OK"
          end
        end

        context "when the credential is restricted to specific senders" do
          let(:credential) { create(:credential, server: server, type: "SMTP", allowed_senders_text: "alice@#{domain.name}") }

          it "accepts a message from an allowed address" do
            expect(send_message_with_headers("From: Alice <alice@#{domain.name}>")).to eq "250 OK"
            message = server.message(QueuedMessage.first.message_id)
            expect(message).to have_attributes(credential_id: credential.id, domain_id: domain.id)
          end

          it "rejects a message from any other address and resets the state" do
            result = send_message_with_headers("From: Bob <bob@#{domain.name}>")
            expect(result).to eq "550 Sender address not permitted for this credential"
            expect(QueuedMessage.count).to eq 0
            expect(client.handle("DATA")).to eq "503 HELO/EHLO, MAIL FROM and RCPT TO before sending data"
          end

          context "when the message has more than one From or Sender header" do
            it "rejects two From headers and resets the state" do
              result = send_message_with_headers("From: alice@#{domain.name}", "From: alice@#{domain.name}")
              expect(result).to eq "550 Message must not have more than one From or Sender header"
              expect(QueuedMessage.count).to eq 0
              expect(client.handle("DATA")).to eq "503 HELO/EHLO, MAIL FROM and RCPT TO before sending data"
            end

            it "counts a From header with whitespace before the colon" do
              result = send_message_with_headers("From : eve@#{domain.name}", "From: alice@#{domain.name}")
              expect(result).to eq "550 Message must not have more than one From or Sender header"
            end

            it "rejects two Sender headers even when the server ignores Sender" do
              result = send_message_with_headers("From: alice@#{domain.name}",
                                                 "Sender: alice@#{domain.name}",
                                                 "Sender: eve@#{domain.name}")
              expect(result).to eq "550 Message must not have more than one From or Sender header"
            end
          end

          context "when the credential is an SMTP-IP credential" do
            let(:auth_plain) { nil }

            it "applies the restriction" do
              create(:credential, server: server, type: "SMTP-IP", key: ip_address, allowed_senders_text: "alice@#{domain.name}")
              client.handle("MAIL FROM: #{mail_from}")
              expect(client.handle("RCPT TO: #{rcpt_to}")).to eq "250 OK"

              result = send_message_with_headers("From: bob@#{domain.name}")
              expect(result).to eq "550 Sender address not permitted for this credential"
            end
          end
        end

        context "when there is no From header" do
          it "rejects the message" do
            expect(send_message_with_headers).to eq "530 From/Sender name is not valid"
          end
        end
      end

      context "when sending an outgoing email" do
        let(:domain) { create(:domain, owner: server) }
        let(:mail_from) { "test@#{domain.name}" }
        let(:auth_plain) { credential.to_smtp_plain }

        it "stores the message and resets the state" do
          client.handle("DATA")
          client.handle("Subject: Test")
          client.handle("From: #{mail_from}")
          client.handle("To: #{rcpt_to}")
          client.handle("")
          client.handle("This is a test message")
          client.handle("\r")
          expect(client.handle(".\r")).to eq "250 OK"
          queued_message = QueuedMessage.first
          expect(queued_message).to have_attributes(
            domain: "example.com",
            server: server
          )

          expect(server.message(queued_message.message_id)).to have_attributes(
            mail_from: mail_from,
            rcpt_to: rcpt_to,
            subject: "Test",
            scope: "outgoing",
            route_id: nil,
            credential_id: credential.id,
            raw_headers: kind_of(String),
            raw_message: kind_of(String)
          )
        end
      end

      context "when sending a bounce message" do
        let(:credential) { nil }
        let(:rcpt_to) { "#{server.token}@#{Postal::Config.dns.return_path_domain}" }

        context "when there is a return path route" do
          let(:domain) { create(:domain, owner: server) }

          before do
            endpoint = create(:http_endpoint, server: server)
            create(:route, domain: domain, server: server, name: "__returnpath__", mode: "Endpoint", endpoint: endpoint)
          end

          it "stores the message for the return path route and resets the state" do
            client.handle("DATA")
            client.handle("Subject: Bounce: Test")
            client.handle("From: #{mail_from}")
            client.handle("To: #{rcpt_to}")
            client.handle("")
            client.handle("This is a test message")
            client.handle("\r")
            expect(client.handle(".\r")).to eq "250 OK"

            queued_message = QueuedMessage.first
            expect(queued_message).to have_attributes(
              domain: Postal::Config.dns.return_path_domain,
              server: server
            )

            expect(server.message(queued_message.message_id)).to have_attributes(
              mail_from: mail_from,
              rcpt_to: rcpt_to,
              subject: "Bounce: Test",
              scope: "incoming",
              route_id: server.routes.first.id,
              domain_id: domain.id,
              credential_id: nil,
              raw_headers: kind_of(String),
              raw_message: kind_of(String),
              bounce: true
            )
          end
        end

        context "when there is no return path route" do
          it "stores the message normally and resets the state" do
            client.handle("DATA")
            client.handle("Subject: Bounce: Test")
            client.handle("From: #{mail_from}")
            client.handle("To: #{rcpt_to}")
            client.handle("")
            client.handle("This is a test message")
            client.handle("\r")
            expect(client.handle(".\r")).to eq "250 OK"

            queued_message = QueuedMessage.first
            expect(queued_message).to have_attributes(
              domain: Postal::Config.dns.return_path_domain,
              server: server
            )

            expect(server.message(queued_message.message_id)).to have_attributes(
              mail_from: mail_from,
              rcpt_to: rcpt_to,
              subject: "Bounce: Test",
              scope: "incoming",
              route_id: nil,
              domain_id: nil,
              credential_id: nil,
              raw_headers: kind_of(String),
              raw_message: kind_of(String),
              bounce: true
            )
          end
        end
      end

      context "when receiving an incoming email" do
        let(:domain) { create(:domain, owner: server) }
        let(:route) { create(:route, server: server, domain: domain) }

        let(:credential) { nil }
        let(:rcpt_to) { "#{route.name}@#{domain.name}" }

        it "stores the message and resets the state" do
          client.handle("DATA")
          client.handle("Subject: Test")
          client.handle("From: #{mail_from}")
          client.handle("To: #{rcpt_to}")
          client.handle("")
          client.handle("This is a test message")
          client.handle("\r")
          expect(client.handle(".\r")).to eq "250 OK"

          queued_message = QueuedMessage.first
          expect(queued_message).to have_attributes(
            domain: domain.name,
            server: server
          )

          expect(server.message(queued_message.message_id)).to have_attributes(
            mail_from: mail_from,
            rcpt_to: rcpt_to,
            subject: "Test",
            scope: "incoming",
            route_id: route.id,
            domain_id: domain.id,
            credential_id: nil,
            raw_headers: kind_of(String),
            raw_message: kind_of(String)
          )
        end
      end
    end
  end

end
