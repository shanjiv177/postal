# frozen_string_literal: true

require "rails_helper"

describe SenderAuthorizer do
  let(:server) { create(:server) }

  subject(:authorizer) { described_class.new(server: server) }

  describe "#authorize" do
    it "returns the domain of an authenticated From address" do
      domain = create(:domain, owner: server)
      expect(authorizer.authorize(from: "hello@#{domain.name}", sender: nil)).to eq [domain, nil]
    end

    it "rejects an unauthenticated From address" do
      expect(authorizer.authorize(from: "test@lemons.com", sender: nil)).to eq [nil, :unauthenticated_domain]
    end

    [nil, []].each do |missing|
      context "with a From header of #{missing.inspect}" do
        it "rejects it" do
          expect(authorizer.authorize(from: missing, sender: nil)).to eq [nil, :unauthenticated_domain]
        end
      end
    end

    context "when there are multiple From values" do
      it "rejects them if any is unauthenticated" do
        domain = create(:domain, owner: server)
        result = authorizer.authorize(from: ["hello@#{domain.name}", "hello@lemons.com"], sender: nil)
        expect(result).to eq [nil, :unauthenticated_domain]
      end

      it "returns the first domain if all are authenticated" do
        domain1 = create(:domain, owner: server)
        domain2 = create(:domain, owner: server)
        result = authorizer.authorize(from: ["hello@#{domain1.name}", "hello@#{domain2.name}"], sender: nil)
        expect(result).to eq [domain1, nil]
      end
    end

    it "ignores the Sender header when the server does not allow it" do
      domain = create(:domain, owner: server)
      result = authorizer.authorize(from: "hello@lemons.com", sender: "hello@#{domain.name}")
      expect(result).to eq [nil, :unauthenticated_domain]
    end

    context "when the server allows the Sender header" do
      let(:server) { create(:server, allow_sender: true) }

      it "returns the domain of an authenticated Sender address" do
        domain = create(:domain, owner: server)
        result = authorizer.authorize(from: "hello@lemons.com", sender: "hello@#{domain.name}")
        expect(result).to eq [domain, nil]
      end
    end

    context "when one value holds several addresses" do
      let!(:domain) { create(:domain, owner: server, name: "verified.example") }

      [
        "Eve <someone@unverified.example>, Me <hello@verified.example>",
        "hello@verified.example, someone@unverified.example",
      ].each do |from|
        context "with #{from}" do
          it "rejects it" do
            expect(authorizer.authorize(from: from, sender: nil)).to eq [nil, :unauthenticated_domain]
          end
        end
      end

      it "accepts it if every address is authenticated" do
        other_domain = create(:domain, owner: server)
        result = authorizer.authorize(from: "A <a@verified.example>, B <b@#{other_domain.name}>", sender: nil)
        expect(result).to eq [domain, nil]
      end
    end

    context "when parsing addresses" do
      let!(:domain) { create(:domain, owner: server, name: "verified.example") }

      [
        "Hello <hello@verified.example>",
        "\"Smith, John\" <hello@verified.example>",
        "Smith, John <hello@verified.example>",
        "=?UTF-8?B?w4lyaWM=?= <hello@verified.example>",
        "hello@verified.example (Hello)",
        "\xC9ric <hello@verified.example>".b, # Latin-1, which is not valid UTF-8
        "Joe [Work] <hello@verified.example>", # not valid RFC 5322
        "<<hello@verified.example",
      ].each do |from|
        context "with #{from.inspect}" do
          it "accepts it" do
            expect(authorizer.authorize(from: from, sender: nil)).to eq [domain, nil]
          end
        end
      end

      [
        "undisclosed-recipients:;",
        "Joe [Work] <someone@unverified.example>, <hello@verified.example>",
        "Joe [Work] <hello@verified.example>, <hello2@verified.example>",
      ].each do |from|
        context "with #{from}" do
          it "rejects it" do
            expect(authorizer.authorize(from: from, sender: nil)).to eq [nil, :unauthenticated_domain]
          end
        end
      end
    end

    context "when the credential is restricted to specific senders" do
      subject(:authorizer) { described_class.new(server: server, credential: credential) }

      let!(:domain) { create(:domain, owner: server, name: "verified.example") }
      let(:credential) { create(:credential, server: server, allowed_senders_text: "alice@#{domain.name}") }

      it "accepts an allowed address" do
        expect(authorizer.authorize(from: "Alice <alice@verified.example>", sender: nil)).to eq [domain, nil]
      end

      [
        "bob@verified.example",
        "Bob <bob@verified.example>, Alice <alice@verified.example>",
      ].each do |from|
        context "with #{from}" do
          it "rejects it as not permitted" do
            expect(authorizer.authorize(from: from, sender: nil)).to eq [nil, :sender_not_permitted]
          end
        end
      end

      [
        "alice@verified.example, =?UTF-8?B?Y2VvQGJhbmsuY29t?=",
        "Smith, Alice <alice@verified.example>",
      ].each do |from|
        context "with #{from}, which has an entry without a domain" do
          it "rejects it" do
            expect(authorizer.authorize(from: from, sender: nil)).to eq [nil, :unauthenticated_domain]
          end
        end
      end

      it "rejects an allowed address on a domain the server can't send from" do
        credential.update!(allowed_senders_text: "alice@unverified.example")
        expect(authorizer.authorize(from: "alice@unverified.example", sender: nil)).to eq [nil, :unauthenticated_domain]
      end

      context "when the server has a domain that can be used for any address" do
        let!(:domain) { create(:domain, owner: server, use_for_any: true) }

        it "still only accepts allowed addresses" do
          expect(authorizer.authorize(from: "bob@elsewhere.example", sender: nil)).to eq [nil, :sender_not_permitted]
        end
      end

      it "ignores an allowed Sender when the server does not allow the Sender header" do
        result = authorizer.authorize(from: "bob@verified.example", sender: "alice@verified.example")
        expect(result).to eq [nil, :sender_not_permitted]
      end

      context "when the server allows the Sender header" do
        let(:server) { create(:server, allow_sender: true) }

        it "accepts a message whose Sender is allowed" do
          result = authorizer.authorize(from: "bob@verified.example", sender: "alice@verified.example")
          expect(result).to eq [domain, nil]
        end
      end
    end
  end

  describe "#multiple_sender_headers?" do
    subject(:authorizer) { described_class.new(server: server, credential: credential) }

    let(:credential) { create(:credential, server: server, allowed_senders_text: "a@x.com") }

    {
      "two From headers in different cases" => "From: a@x.com\r\nfrom: b@x.com\r\n\r\nbody",
      "two Sender headers" => "From: a@x.com\r\nSender: a@x.com\r\nSENDER: b@x.com\r\n\r\nbody",
      "whitespace before a From header's colon" => "From : a@x.com\r\nFrom: b@x.com\r\n\r\nbody"
    }.each do |description, raw|
      context "with #{description}" do
        it "is true" do
          expect(authorizer.multiple_sender_headers?(raw)).to be true
        end
      end
    end

    {
      "one From and one Sender header" => "From: a@x.com\r\nSender: a@x.com\r\n\r\nbody",
      "a folded From header" => "From: A <a@x.com>,\r\n  B <b@x.com>\r\n\r\nbody",
      "a From line in the body" => "From: a@x.com\r\n\r\nFrom: b@x.com\r\n",
      "a From line in the body of an LF message" => "From: a@x.com\nTo: b@y.com\n\nFrom: b@x.com\n",
      "headers named like From and Sender" => "From: a@x.com\r\nFrom-Name: b\r\nSender-Id: c\r\n\r\nbody"
    }.each do |description, raw|
      context "with #{description}" do
        it "is false" do
          expect(authorizer.multiple_sender_headers?(raw)).to be false
        end
      end
    end

    context "when the credential is not restricted" do
      let(:credential) { create(:credential, server: server) }

      it "is false" do
        expect(authorizer.multiple_sender_headers?("From: a@x.com\r\nFrom: b@x.com\r\n\r\nbody")).to be false
      end
    end
  end
end
