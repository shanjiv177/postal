# frozen_string_literal: true

# == Schema Information
#
# Table name: credentials
#
#  id                   :integer          not null, primary key
#  allowed_senders_text :text(65535)
#  hold                 :boolean          default(FALSE)
#  key                  :string(255)
#  last_used_at         :datetime
#  name                 :string(255)
#  options              :text(65535)
#  type                 :string(255)
#  uuid                 :string(255)
#  created_at           :datetime
#  updated_at           :datetime
#  server_id            :integer
#

require "rails_helper"

describe Credential do
  describe "allowed senders" do
    let(:credential) { build(:credential) }

    it "normalises the entries" do
      credential.allowed_senders_text = " Alice@Example.com \r\n\n  bob@example.com\nALICE@example.com\n"
      credential.valid?
      expect(credential.allowed_senders_text).to eq "alice@example.com\nbob@example.com"
    end

    it "stores nil and is unrestricted when there are no entries" do
      credential.allowed_senders_text = " \r\n \n"
      expect(credential).to be_valid
      expect(credential.allowed_senders_text).to be nil
      expect(credential.restricted_senders?).to be false
      expect(credential.sender_allowed?("anyone@example.com")).to be true
    end

    [
      "example.com",
      "@example.com",
      "alice@",
      "alice@example",
      "<alice@example.com>",
      "alice@bob@example.com",
    ].each do |entry|
      context "with #{entry}" do
        it "is invalid" do
          credential.allowed_senders_text = "valid@example.com\n#{entry}"
          expect(credential).not_to be_valid
          expect(credential.errors[:allowed_senders_text].join).to include entry
        end
      end
    end

    describe "#sender_allowed?" do
      before { credential.allowed_senders_text = "alice@example.com" }

      it "allows a listed address in any case" do
        expect(credential.restricted_senders?).to be true
        expect(credential.sender_allowed?("Alice@EXAMPLE.com")).to be true
      end

      [
        "bob@example.com",
        "alice+news@example.com",
        "alice@mail.example.com",
      ].each do |address|
        context "with #{address}" do
          it "does not allow it" do
            expect(credential.sender_allowed?(address)).to be false
          end
        end
      end
    end
  end
end
