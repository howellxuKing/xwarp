package api

import (
	"encoding/base64"
	"fmt"
	"os"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/sirupsen/logrus"
	"trojan-panel/dao"
	"trojan-panel/model/constant"
	"trojan-panel/model/dto"
	"trojan-panel/model/vo"
	"trojan-panel/service"
	"trojan-panel/subscriptionrules"
)

// ClashSubscribe 获取Clash订阅地址
func ClashSubscribe(c *gin.Context) {
	accountVo := service.GetCurrentAccount(c)
	token, err := dao.Security.Subscription(accountVo.Id, false)
	if err != nil {
		vo.Fail("读取订阅失败", c)
		return
	}
	c.Header("Cache-Control", "no-store")
	vo.Success(SubscriptionURL(token), c)
}

// ClashSubscribeForSb 获取指定人的Clash订阅地址
func ClashSubscribeForSb(c *gin.Context) {
	var accountRequiredIdDto dto.RequiredIdDto
	_ = c.ShouldBindQuery(&accountRequiredIdDto)
	if err := validate.Struct(&accountRequiredIdDto); err != nil {
		vo.Fail(constant.ValidateFailed, c)
		return
	}
	token, err := dao.Security.Subscription(*accountRequiredIdDto.Id, false)
	if err != nil {
		vo.Fail("读取订阅失败", c)
		return
	}
	c.Header("Cache-Control", "no-store")
	vo.Success(SubscriptionURL(token), c)
}

// Subscribe 订阅
func Subscribe(c *gin.Context) {
	token := c.Param("token")
	_, pass, err := dao.Security.ResolveSubscription(token)
	if err != nil {
		decoded, decodeErr := base64.StdEncoding.DecodeString(token)
		if decodeErr != nil || !dao.Security.LegacySubscriptionAllowed(string(decoded)) {
			c.AbortWithStatus(404)
			return
		}
		pass = string(decoded)
	}
	c.Header("Cache-Control", "no-store")
	//if strings.HasPrefix(userAgent, constant.ClashforWindows) {
	account, userInfo, clashConfigYaml, _, err := service.SubscribeClash(pass)
	if err != nil {
		vo.Fail(err.Error(), c)
		return
	}
	rules, err := getClashRules()
	if err != nil {
		vo.Fail(err.Error(), c)
		return
	}
	result := fmt.Sprintf("%s\n%s", string(clashConfigYaml), rules)

	c.Header("content-disposition", fmt.Sprintf("attachment; filename=%s.yaml", *account.Username))
	c.Header("profile-update-interval", "12")
	c.Header("subscription-userinfo", userInfo)
	c.String(200, result)
	return
	//}
	//vo.Fail("This client is not supported", c)
}

// Local destinations and process rules first, then the websites saved in
// template settings, then the visible template. The lists come from the system
// row, so a subscription refresh after save does not depend on a sidecar file.
func getClashRules() (string, error) {
	proxy, direct, err := service.LoadClashManualDomains()
	if err != nil {
		return "", err
	}
	rules, err := subscriptionrules.Compose(getBaseClashRules(), subscriptionrules.ManualRules(proxy, direct), constant.ClashLocalRules)
	if err != nil {
		logrus.Errorf("compose clash subscription rules: %v", err)
		return "", fmt.Errorf("订阅规则格式错误，请联系管理员检查模板设置")
	}
	return rules, nil
}

// getBaseClashRules 返回基础订阅规则
// 优先读取面板可编辑的规则模板文件（config/template/template-clash-rule.yaml，系统设置→Clash规则 保存后即写入）；
// 文件缺失、为空或匹配已知旧版默认内容时，采用当前内置规则。
// 管理员修改过的模板会保留，并展开大陆域名占位行。进程直连不在这里改模板，由 Compose 补进订阅。
func getBaseClashRules() string {
	content, err := os.ReadFile(constant.ClashRuleFilePath)
	return subscriptionrules.ResolveBase(string(content), err, service.DefaultClashRules(), expandSavedClashRules, acceptSavedClashRules)
}

// expandSavedClashRules keeps a customized template, expanding the legacy mainland marker when present.
func expandSavedClashRules(rules string) (string, error) {
	if !strings.Contains(rules, constant.ClashDomesticMarker) {
		return rules, nil
	}
	// 自定义模板也要展开大陆域名块，否则国内网站会退化为按 IP 判定
	return service.ApplyDomesticRules(rules)
}

func acceptSavedClashRules(rules string) error {
	// 模板把未匹配流量兜底成直连、或让 GEOIP,cn 解析域名时，规则模式会把国外站点送去直连。
	// 这类模板直接作废，回落到内置默认规则，避免客户端拿到一份「全局能用、规则不能用」的配置。
	if policyErr := subscriptionrules.ValidatePolicy(rules); policyErr != nil {
		logrus.Warnf("自定义 Clash 规则模板不满足分流模型，本次订阅改用内置默认规则: %v", policyErr)
		return policyErr
	}
	return nil
}
