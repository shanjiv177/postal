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
  end
end
